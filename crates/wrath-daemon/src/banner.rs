//! The short human banner `wrathd` prints on stderr once the hub is running.
//!
//! ```text
//! Wrath 0.1.0 is running
//!   Open        http://localhost:8787
//!   Sign in     run `wrathd token` for a one-click link
//!   Running     6 integrations
//!   Problem     hue: could not reach the bridge (retrying in 30s)
//! ```

use std::net::{IpAddr, Ipv4Addr, SocketAddr, UdpSocket};
use std::path::PathBuf;

use crate::integrations::{IntegrationState, IntegrationStatus};

/// The address people should open for a listener bound to `addr`.
///
/// A wildcard bind (`0.0.0.0` / `::`) is reachable locally through loopback.
pub fn open_url(addr: SocketAddr) -> String {
    let host = match addr.ip() {
        IpAddr::V4(ip) if ip.is_unspecified() => IpAddr::V4(Ipv4Addr::LOCALHOST),
        IpAddr::V6(ip) if ip.is_unspecified() => IpAddr::V4(Ipv4Addr::LOCALHOST),
        ip => ip,
    };
    match host {
        IpAddr::V4(ip) => format!("http://{ip}:{}", addr.port()),
        IpAddr::V6(ip) => format!("http://[{ip}]:{}", addr.port()),
    }
}

/// Ask the OS which local address it would use for an external destination.
/// Connecting a UDP socket selects a route without sending a datagram.
pub fn lan_address(bind: SocketAddr) -> Option<SocketAddr> {
    if !bind.ip().is_unspecified() {
        return None;
    }
    let socket = UdpSocket::bind((Ipv4Addr::UNSPECIFIED, 0)).ok()?;
    socket.connect((Ipv4Addr::new(192, 0, 2, 1), 80)).ok()?;
    let ip = socket.local_addr().ok()?.ip();
    (!ip.is_loopback() && !ip.is_unspecified()).then(|| SocketAddr::new(ip, bind.port()))
}

/// What to say when the hub listens beyond this computer (any address but loopback): that
/// other devices can reach it, and that it speaks plain HTTP. `None` on loopback.
pub fn network_notice(addr: SocketAddr) -> Option<[String; 2]> {
    if addr.ip().is_loopback() {
        return None;
    }
    Some([
        format!(
            "other devices on your network can reach the hub on port {}",
            addr.port()
        ),
        "it speaks plain HTTP, so use this only on a network you trust".to_string(),
    ])
}

/// One-click sign-in link carrying the access token in the URL fragment.
///
/// The fragment never reaches the server or its logs; the web app reads it once.
pub fn sign_in_link(addr: SocketAddr, token: &str) -> String {
    format!("{}/#token={token}", open_url(addr))
}

/// What the hub created on a first run, shown above the banner.
#[derive(Debug, Clone, Default)]
pub struct FirstRun {
    /// New configuration file, when the hub wrote one.
    pub config: Option<PathBuf>,
    /// Data folder.
    pub data_dir: Option<PathBuf>,
    /// New access token file.
    pub token_file: Option<PathBuf>,
    /// New vault key file.
    pub vault_key: Option<PathBuf>,
}

impl FirstRun {
    /// Returns `true` when nothing was created.
    pub fn is_empty(&self) -> bool {
        self.config.is_none() && self.token_file.is_none() && self.vault_key.is_none()
    }

    /// Lines describing what was created.
    pub fn render(&self) -> String {
        let mut out = String::new();
        if self.config.is_some() {
            out.push_str("No configuration found, so the hub created one\n");
        } else {
            out.push_str("First start: the hub created its own credentials\n");
        }
        let rows = [
            ("Config", &self.config),
            ("Data", &self.data_dir),
            ("Token", &self.token_file),
            ("Vault key", &self.vault_key),
        ];
        for (label, path) in rows {
            if let Some(path) = path {
                out.push_str(&format!("  {label:<10}{}\n", path.display()));
            }
        }
        if self.token_file.is_some() || self.vault_key.is_some() {
            out.push_str("  Keep these files private and include them in your backups.\n");
        }
        out
    }
}

/// Everything the banner shows.
pub struct BannerInput<'a> {
    /// Hub version, e.g. `0.1.0`.
    pub version: &'a str,
    /// Address the HTTP listener bound to.
    pub http_addr: SocketAddr,
    /// Current integration statuses.
    pub integrations: Vec<&'a IntegrationStatus>,
    /// Whether Apple Home is turned on.
    pub homekit: bool,
    /// Current Unix time in milliseconds.
    pub now_ms: i64,
}

/// Renders the banner.
pub fn render(input: &BannerInput<'_>) -> String {
    let mut out = format!("Wrath {} is running\n", input.version);
    out.push_str(&format!("  {:<12}{}\n", "Open", open_url(input.http_addr)));
    if let Some(addr) = lan_address(input.http_addr) {
        out.push_str(&format!("  {:<12}{}\n", "On LAN", open_url(addr)));
    }
    if let Some([reach, plain]) = network_notice(input.http_addr) {
        out.push_str(&format!("  {:<12}{reach}\n", "Network"));
        out.push_str(&format!("  {:<12}{plain}\n", ""));
    }
    out.push_str(&format!(
        "  {:<12}run `wrathd token` for a one-click link\n",
        "Sign in"
    ));
    if input.homekit {
        out.push_str(&format!(
            "  {:<12}run `wrathd homekit` for the pairing code\n",
            "Apple Home"
        ));
    }
    let running = input
        .integrations
        .iter()
        .filter(|status| status.state == IntegrationState::Running)
        .count();
    let running_text = match running {
        0 if input.integrations.is_empty() => "no integrations yet".to_string(),
        1 => "1 integration".to_string(),
        n => format!("{n} integrations"),
    };
    // The hub is up before its integrations know whether their devices answer.
    let starting: Vec<&str> = input
        .integrations
        .iter()
        .filter(|status| status.state == IntegrationState::Starting)
        .map(|status| status.name.as_str())
        .collect();
    // While every integration is still starting, the Starting line says it: "0 running" would
    // read as if none worked.
    if running > 0 || starting.is_empty() {
        out.push_str(&format!("  {:<12}{running_text}\n", "Running"));
    }
    if !starting.is_empty() {
        out.push_str(&format!(
            "  {:<12}{} (each says here when it works, or what is wrong)\n",
            "Starting",
            starting.join(", ")
        ));
    }
    for status in &input.integrations {
        if status.state == IntegrationState::Starting {
            continue;
        }
        if let Some(line) = status.problem_line(input.now_ms) {
            out.push_str(&format!("  {:<12}{line}\n", "Problem"));
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn status(id: &str, state: IntegrationState, message: Option<&str>) -> IntegrationStatus {
        let mut status = IntegrationStatus::starting(id, 0);
        let retry = (state == IntegrationState::Retrying).then_some(30_000);
        status.transition(state, message.map(str::to_string), retry, 0);
        status
    }

    #[test]
    fn banner_matches_the_contract_shape() {
        let hue = status(
            "hue",
            IntegrationState::Retrying,
            Some("Could not reach the bridge"),
        );
        let mqtt = status("mqtt", IntegrationState::Running, None);
        let text = render(&BannerInput {
            version: "0.1.0",
            http_addr: "127.0.0.1:8787".parse().expect("addr"),
            integrations: vec![&hue, &mqtt],
            homekit: false,
            now_ms: 0,
        });
        assert_eq!(
            text,
            format!("Wrath 0.1.0 is running\n\
             \x20 Open        http://{}:8787\n\
             \x20 Sign in     run `wrathd token` for a one-click link\n\
             \x20 Running     1 integration\n\
             \x20 Problem     hue: could not reach the bridge (retrying in 30s)\n", Ipv4Addr::LOCALHOST)
        );
    }

    #[test]
    fn the_first_start_says_what_is_starting_never_zero_running() {
        let discovery = IntegrationStatus::starting("discovery", 0);
        let text = render(&BannerInput {
            version: "0.1.0",
            http_addr: "127.0.0.1:8787".parse().expect("addr"),
            integrations: vec![&discovery],
            homekit: false,
            now_ms: 0,
        });
        assert!(!text.contains("0 integrations"), "{text}");
        assert!(text.contains("  Starting    Device discovery (each says here when it works, or what is wrong)\n"), "{text}");
    }

    #[test]
    fn only_wildcards_offer_an_additional_lan_link() {
        for bind in ["127.0.0.1:9000", "[::1]:9000", "192.0.2.5:9000"] {
            assert_eq!(lan_address(bind.parse().unwrap()), None);
        }
        for bind in ["0.0.0.0:9000", "[::]:9000"] {
            let bind = bind.parse().unwrap();
            assert_eq!(open_url(bind), "http://127.0.0.1:9000");
            if let Some(lan) = lan_address(bind) {
                assert!(lan.is_ipv4() && !lan.ip().is_loopback() && !lan.ip().is_unspecified());
                assert_eq!(lan.port(), bind.port());
            }
        }
    }

    #[test]
    fn wildcard_binds_open_through_loopback() {
        let addr: SocketAddr = "0.0.0.0:8787".parse().expect("addr");
        assert_eq!(open_url(addr), "http://127.0.0.1:8787");
        assert_eq!(
            sign_in_link(addr, "wrath_root_x"),
            "http://127.0.0.1:8787/#token=wrath_root_x"
        );
        let text = render(&BannerInput {
            version: "0.1.0",
            http_addr: addr,
            integrations: Vec::new(),
            homekit: true,
            now_ms: 0,
        });
        assert!(text.contains(
            "  Network     other devices on your network can reach the hub on port 8787\n\
             \x20             it speaks plain HTTP, so use this only on a network you trust\n"
        ));
        assert!(text.contains("no integrations yet"));
        assert!(!text.contains("Apple Homerun"));
        assert!(text.contains("Apple Home  run `wrathd homekit`"));
    }

    #[test]
    fn a_hub_on_a_network_address_says_so_and_loopback_does_not() {
        for bind in ["192.168.1.20:8787", "[::]:8787", "0.0.0.0:8787"] {
            let addr: SocketAddr = bind.parse().expect("addr");
            let text = render(&BannerInput {
                version: "0.1.0",
                http_addr: addr,
                integrations: Vec::new(),
                homekit: false,
                now_ms: 0,
            });
            assert!(text.contains("can reach the hub on port 8787"), "{bind}: {text}");
            assert!(text.contains("plain HTTP"), "{bind}: {text}");
        }
        for bind in ["127.0.0.1:8787", "[::1]:8787"] {
            assert!(network_notice(bind.parse().expect("addr")).is_none(), "{bind}");
        }
    }

    #[test]
    fn first_run_lists_created_files() {
        let first = FirstRun {
            config: Some(PathBuf::from("/srv/wrath/wrath.toml")),
            data_dir: Some(PathBuf::from("/srv/wrath/data")),
            token_file: Some(PathBuf::from("/srv/wrath/data/access-token")),
            vault_key: None,
        };
        let text = first.render();
        assert!(text.starts_with("No configuration found, so the hub created one\n"));
        assert!(text.contains("  Config    /srv/wrath/wrath.toml\n"));
        assert!(text.contains("  Token     /srv/wrath/data/access-token\n"));
        assert!(!text.contains("Vault key"));
    }
}
