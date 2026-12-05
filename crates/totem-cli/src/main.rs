//! `totem` binary entry point.
//!
//! Exit codes: 0 done, 1 failed, 2 usage, 3 can't reach the hub, 4 not signed in or not
//! allowed, 5 not found. `totem dev adapter` keeps its own codes, and `totem --help` says
//! so: a usage error there exits 64, because `totem dev adapter diff --fail-on-escalation`
//! uses 2 for an escalation and `totem dev adapter verify` uses 3 for a revoked package.

use std::ffi::OsString;
use std::io::{self, Write as _};
use std::process::ExitCode;

use clap::Parser;
use totem_cli::cli::{Cli, Command, DevCommand};
use totem_cli::format::sanitize_terminal;
use totem_cli::problem::{Exit, Problem};

/// The words of the command line that are not flags or flags' values: `totem --url x dev
/// adapter new` gives `dev`, `adapter`, `new`.
fn words(args: &[OsString]) -> Vec<String> {
    let mut skip_next = false;
    let mut out = Vec::new();
    for arg in args.iter().skip(1) {
        let text = arg.to_string_lossy();
        if skip_next {
            skip_next = false;
            continue;
        }
        if matches!(text.as_ref(), "--url" | "--token" | "--config") {
            skip_next = true;
            continue;
        }
        if text.starts_with('-') {
            continue;
        }
        out.push(text.into_owned());
    }
    out
}

/// Whether the command is `totem dev adapter ...`, which keeps its own exit codes.
fn is_dev_adapter(args: &[OsString]) -> bool {
    let words = words(args);
    words.first().is_some_and(|w| w == "dev") && words.get(1).is_some_and(|w| w == "adapter")
}

/// One sentence for a command line clap refused: what is missing or wrong, the usage line,
/// and where to read more.
fn usage_message(err: &clap::Error) -> String {
    use clap::error::{ContextKind, ContextValue, ErrorKind};
    let rendered = err.render().to_string();
    let usage = rendered
        .lines()
        .find_map(|line| line.trim().strip_prefix("Usage: "))
        .map(str::to_owned);
    // `totem dev [OPTIONS] <COMMAND>` is read with `totem dev --help`.
    let command = usage.as_deref().map_or_else(
        || "totem".to_owned(),
        |usage| {
            usage
                .split_whitespace()
                .take_while(|word| !word.starts_with(['[', '<', '-']))
                .collect::<Vec<_>>()
                .join(" ")
        },
    );
    let said = match err.kind() {
        ErrorKind::MissingRequiredArgument => match err.get(ContextKind::InvalidArg) {
            Some(ContextValue::Strings(missing)) => {
                let missing: Vec<&str> = missing.iter().map(|arg| arg.trim_end_matches('.')).collect();
                format!("Missing {}", missing.join(", "))
            }
            _ => "Something this command needs is missing".to_owned(),
        },
        ErrorKind::DisplayHelpOnMissingArgumentOrSubcommand | ErrorKind::MissingSubcommand => {
            "Say which command to run".to_owned()
        }
        _ => {
            let first = rendered.lines().next().unwrap_or("").trim();
            let first = first.strip_prefix("error: ").unwrap_or(first).trim_end_matches(['.', ':']);
            totem_cli::home::text::capitalize(first)
        }
    };
    match usage {
        Some(usage) => format!("{said}. Use it like this: `{usage}`. Run `{command} --help` to see more."),
        None => format!("{said}. Run `{command} --help` to see how to use it."),
    }
}

#[tokio::main]
async fn main() -> ExitCode {
    totem_cli::closed_pipe::install();
    let args: Vec<OsString> = std::env::args_os().collect();
    let json = args.iter().any(|a| a == "--json");
    let cli = match Cli::try_parse_from(&args) {
        Ok(cli) => cli,
        Err(err) => {
            // `--help` and `--version` are not errors: clap prints them to stdout.
            if !err.use_stderr() {
                let _ = err.print();
                return ExitCode::SUCCESS;
            }
            let code = if is_dev_adapter(&args) { 64 } else { Exit::Usage.code() };
            if json {
                let problem = Problem::usage("usage", usage_message(&err));
                let _ = writeln!(io::stdout(), "{}", problem.to_json());
            } else {
                let _ = err.print();
            }
            return ExitCode::from(code);
        }
    };

    let stdin = io::stdin();
    let mut input = stdin.lock();
    let mut stdout = totem_cli::closed_pipe::ExitOnClosedPipe(io::stdout());
    let mut stderr = totem_cli::closed_pipe::ExitOnClosedPipe(io::stderr());

    // With `--json`, a run prints one document: what the command printed, or its error, or
    // both in one object. Only the watches stream, one document per line, as they arrive.
    if json && !streams(&cli.command) {
        let mut printed = Vec::new();
        let result = totem_cli::run(cli, &mut input, &mut printed, &mut stderr).await;
        let problem = result.err().map(|mut problem| {
            if problem.raw_exit.is_some() {
                problem.message = totem_cli::adapter::sanitize_untrusted(&problem.message);
            }
            problem
        });
        let _ = stdout.write_all(&totem_cli::problem::one_document(&printed, problem.as_ref()));
        let _ = stdout.flush();
        return problem.map_or(ExitCode::SUCCESS, |problem| ExitCode::from(problem.exit_code()));
    }

    match totem_cli::run(cli, &mut input, &mut stdout, &mut stderr).await {
        Ok(()) => ExitCode::SUCCESS,
        Err(problem) if problem.raw_exit.is_some() && !json => {
            // `totem dev adapter` keeps its earlier output, with its report on stdout untouched.
            // Its errors quote names read from the artifact, so they are cleaned like its report.
            let message = totem_cli::adapter::sanitize_untrusted(&problem.message);
            let _ = writeln!(stderr, "error: {message}");
            ExitCode::from(problem.exit_code())
        }
        Err(problem) => {
            if json {
                let _ = writeln!(stdout, "{}", problem.to_json());
            } else {
                // Problems can carry text from the hub: strip terminal escapes first.
                let _ = writeln!(stderr, "{}", sanitize_terminal(&problem.message));
            }
            ExitCode::from(problem.exit_code())
        }
    }
}

/// Whether `command` streams what it sees, one document per line, until it is stopped.
fn streams(command: &Command) -> bool {
    match command {
        Command::Watch(_) => true,
        Command::Dev(dev) => matches!(dev.command, DevCommand::Watch(_)),
        _ => false,
    }
}
