//! Hand-rolled command line parsing for the simulated home binary.
//!
//! No dependency is added: the flag set is small and fixed, and every value is validated
//! before it reaches the wiring.

use std::net::{IpAddr, SocketAddr};

use crate::SimulatedHomeConfig;

/// Usage text printed for `--help`.
pub const USAGE: &str = "\
simulated-home — local simulated Totem house with a live HomeKit bridge

USAGE:
    cargo run -p simulated-home -- [OPTIONS]

OPTIONS:
    --bind <ADDR>          HTTP/SSE bind address (default 127.0.0.1:7777)
    --homekit-port <PORT>  HAP-IP bridge port (default 51826, 0 = ephemeral)
    --homekit-bind <IP>    HAP-IP bridge bind address (default 127.0.0.1)
    --mdns                 publish a real _hap._tcp mDNS advertisement
    --no-mdns              keep the in-memory advertiser (default)
    --setup-code <CODE>    fixed HAP setup code, XXX-XX-XXX or 8 digits
    --setup-id <ID>        fixed 4-character HAP setup id (0-9, A-Z)
    --token <TOKEN>        fixed HTTP bearer token (>= 32 printable characters)
    --tick-ms <MS>         simulation tick interval in milliseconds (default 1000)
    --seed <N>             seed for the deterministic simulation PRNG
    -h, --help             print this help

ENVIRONMENT (used when the matching flag is absent):
    TOTEM_SIM_TOKEN, TOTEM_SIM_SETUP_CODE, TOTEM_SIM_SETUP_ID
";

/// Parsed command line.
#[derive(Debug, Clone)]
pub struct CliOptions {
    /// Configuration to boot with.
    pub config: SimulatedHomeConfig,
    /// `true` when `--help` was requested.
    pub help: bool,
}

fn parse_socket(raw: &str, flag: &str) -> Result<SocketAddr, String> {
    raw.parse::<SocketAddr>()
        .map_err(|e| format!("invalid {flag} value '{raw}': {e}"))
}

fn parse_ip(raw: &str, flag: &str) -> Result<IpAddr, String> {
    raw.parse::<IpAddr>()
        .map_err(|e| format!("invalid {flag} value '{raw}': {e}"))
}

fn parse_u16(raw: &str, flag: &str) -> Result<u16, String> {
    raw.parse::<u16>()
        .map_err(|e| format!("invalid {flag} value '{raw}': {e}"))
}

fn parse_u64(raw: &str, flag: &str) -> Result<u64, String> {
    raw.parse::<u64>()
        .map_err(|e| format!("invalid {flag} value '{raw}': {e}"))
}

/// Parses `args` (without the program name) into [`CliOptions`].
pub fn parse_args<I>(args: I) -> Result<CliOptions, String>
where
    I: IntoIterator<Item = String>,
{
    let mut config = SimulatedHomeConfig::default();
    let mut help = false;

    // Environment fallbacks first so an explicit flag always wins.
    if let Ok(token) = std::env::var("TOTEM_SIM_TOKEN") {
        if !token.trim().is_empty() {
            config.token = Some(token.trim().to_string());
        }
    }
    if let Ok(code) = std::env::var("TOTEM_SIM_SETUP_CODE") {
        if !code.trim().is_empty() {
            config.setup_code = Some(code.trim().to_string());
        }
    }
    if let Ok(id) = std::env::var("TOTEM_SIM_SETUP_ID") {
        if !id.trim().is_empty() {
            config.setup_id = Some(id.trim().to_string());
        }
    }

    let mut iter = args.into_iter();
    while let Some(arg) = iter.next() {
        let (flag, inline) = match arg.split_once('=') {
            Some((flag, value)) if flag.starts_with("--") => {
                (flag.to_string(), Some(value.to_string()))
            }
            _ => (arg.clone(), None),
        };
        let mut value = |flag: &str| -> Result<String, String> {
            match inline.clone() {
                Some(v) => Ok(v),
                None => iter
                    .next()
                    .ok_or_else(|| format!("{flag} requires a value")),
            }
        };

        match flag.as_str() {
            "-h" | "--help" => help = true,
            "--bind" => config.bind = parse_socket(&value("--bind")?, "--bind")?,
            "--homekit-bind" => {
                config.homekit_bind = parse_ip(&value("--homekit-bind")?, "--homekit-bind")?
            }
            "--homekit-port" => {
                config.homekit_port = parse_u16(&value("--homekit-port")?, "--homekit-port")?
            }
            "--mdns" => config.mdns = true,
            "--no-mdns" => config.mdns = false,
            "--setup-code" => config.setup_code = Some(value("--setup-code")?),
            "--setup-id" => config.setup_id = Some(value("--setup-id")?),
            "--token" => config.token = Some(value("--token")?),
            "--tick-ms" => {
                let ms = parse_u64(&value("--tick-ms")?, "--tick-ms")?;
                if ms == 0 || ms > 60_000 {
                    return Err("--tick-ms must be between 1 and 60000".to_string());
                }
                config.tick_ms = ms;
            }
            "--seed" => config.seed = parse_u64(&value("--seed")?, "--seed")?,
            other => return Err(format!("unknown argument '{other}'")),
        }
    }

    Ok(CliOptions { config, help })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn args(list: &[&str]) -> Vec<String> {
        list.iter().map(|s| s.to_string()).collect()
    }

    #[test]
    fn defaults_are_loopback_only() {
        let opts = parse_args(args(&[])).unwrap();
        assert!(!opts.help);
        assert_eq!(opts.config.bind.to_string(), "127.0.0.1:7777");
        assert_eq!(opts.config.homekit_bind.to_string(), "127.0.0.1");
        assert_eq!(opts.config.homekit_port, 51826);
        assert!(!opts.config.mdns);
        assert_eq!(opts.config.tick_ms, 1000);
    }

    #[test]
    fn parses_every_flag_in_both_forms() {
        let opts = parse_args(args(&[
            "--bind",
            "127.0.0.1:0",
            "--homekit-port=0",
            "--homekit-bind",
            "127.0.0.2",
            "--mdns",
            "--setup-code",
            "123-45-678",
            "--setup-id=AB12",
            "--token",
            "0123456789abcdef0123456789abcdef",
            "--tick-ms",
            "250",
            "--seed",
            "7",
        ]))
        .unwrap();
        assert_eq!(opts.config.bind.port(), 0);
        assert_eq!(opts.config.homekit_port, 0);
        assert_eq!(opts.config.homekit_bind.to_string(), "127.0.0.2");
        assert!(opts.config.mdns);
        assert_eq!(opts.config.setup_code.as_deref(), Some("123-45-678"));
        assert_eq!(opts.config.setup_id.as_deref(), Some("AB12"));
        assert_eq!(opts.config.tick_ms, 250);
        assert_eq!(opts.config.seed, 7);
    }

    #[test]
    fn rejects_unknown_flags_and_bad_values() {
        assert!(parse_args(args(&["--nope"])).is_err());
        assert!(parse_args(args(&["--bind", "not-an-address"])).is_err());
        assert!(parse_args(args(&["--homekit-port", "70000"])).is_err());
        assert!(parse_args(args(&["--tick-ms", "0"])).is_err());
        assert!(parse_args(args(&["--token"])).is_err());
    }

    #[test]
    fn help_flag_is_recognised() {
        assert!(parse_args(args(&["--help"])).unwrap().help);
        assert!(parse_args(args(&["-h"])).unwrap().help);
    }
}
