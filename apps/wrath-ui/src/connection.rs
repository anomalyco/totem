//! Pure connection rules: hub addresses, the saved connection, the sign-in link fragment, and
//! the reconnect schedule. No I/O; [`crate::store`] reads and writes what these functions shape.

use std::path::PathBuf;

use serde::{Deserialize, Serialize};

use crate::hub_error::HubError;

/// Address the Connect screen offers first: the hub's default bind.
pub const DEFAULT_HUB_URL: &str = "http://127.0.0.1:8787";

/// First reconnect delay after the hub drops.
pub const RECONNECT_FIRST_MS: u64 = 1_000;
/// Longest wait between two reconnect attempts.
pub const RECONNECT_MAX_MS: u64 = 30_000;

/// Normalises what a person typed into a hub address (`scheme://host[:port]`, no trailing `/`).
///
/// A bare `host:port` gets `http://`. Anything else that is not `http` or `https`, is empty, or
/// carries whitespace is refused.
pub fn normalize_address(input: &str) -> Result<String, HubError> {
    let trimmed = input.trim();
    if trimmed.is_empty() || trimmed.chars().any(char::is_whitespace) {
        return Err(HubError::BadAddress);
    }
    let with_scheme = match trimmed.split_once("://") {
        Some((scheme, rest))
            if scheme.eq_ignore_ascii_case("http") || scheme.eq_ignore_ascii_case("https") =>
        {
            format!("{scheme}://{}", rest.trim_end_matches('/'))
        }
        Some(_) => return Err(HubError::BadAddress),
        None => format!("http://{}", trimmed.trim_end_matches('/')),
    };
    let host = display_host(&with_scheme);
    if host.is_empty() || host.starts_with(':') || host.contains('@') {
        return Err(HubError::BadAddress);
    }
    Ok(with_scheme)
}

/// The address without its scheme, for sentences like "Can't reach the hub at 127.0.0.1:8787".
pub fn display_host(url: &str) -> &str {
    url.split_once("://").map_or(url, |(_, rest)| rest)
}

/// `true` for an address on this computer: `127.0.0.1`, `[::1]` or `localhost`. Only such a
/// hub is ever sent the access token the app reads from the hub's own files.
pub fn is_loopback(url: &str) -> bool {
    let rest = url.split_once("://").map_or(url, |(_, r)| r);
    let authority = rest.split(['/', '?', '#']).next().unwrap_or("");
    let host = match authority.strip_prefix('[') {
        Some(v6) => v6.split(']').next().unwrap_or(""),
        None => authority.split(':').next().unwrap_or(""),
    };
    host.eq_ignore_ascii_case("localhost")
        || host.parse::<std::net::IpAddr>().is_ok_and(|ip| ip.is_loopback())
}

/// Wait before reconnect attempt number `attempt` (0-based): 1 s doubling to 30 s.
pub fn reconnect_delay_ms(attempt: u32) -> u64 {
    RECONNECT_FIRST_MS
        .saturating_mul(1u64 << attempt.min(16))
        .min(RECONNECT_MAX_MS)
}

/// Reads the access token from a sign-in link fragment such as `#token=abc` (from
/// `wrathd token`). Other fragment parameters are ignored; `%XX` escapes are decoded.
pub fn token_from_fragment(fragment: &str) -> Option<String> {
    let body = fragment.strip_prefix('#').unwrap_or(fragment);
    body.split('&')
        .find_map(|pair| pair.strip_prefix("token="))
        .map(percent_decode)
        .map(|t| t.trim().to_owned())
        .filter(|t| !t.is_empty())
}

/// Builds a sign-in link matching `wrathd token` (`<base_url>/#token=<encoded>`).
pub fn connect_link(base_url: &str, token: &str) -> String {
    let base = base_url.trim().trim_end_matches('/');
    format!("{base}/#token={}", percent_encode(token.trim()))
}

/// Parses a scanned QR payload or `wrath://` link into a hub address and access token.
///
/// Accepts either:
/// - `http(s)://host[:port][/]#token=<token>` (the link `wrathd token` prints), or
/// - `wrath://connect#url=<encoded>&token=<encoded>` (or `?` instead of `#`).
pub fn parse_connect_link(raw: &str) -> Option<crate::client::ConnectionConfig> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.chars().any(char::is_control) {
        return None;
    }
    let (base_raw, raw_token) = if let Some(rest) = trimmed.strip_prefix("wrath://") {
        let (path, params) = rest
            .split_once('#')
            .or_else(|| rest.split_once('?'))?;
        if !path.trim_end_matches('/').eq_ignore_ascii_case("connect") {
            return None;
        }
        let mut url = None;
        let mut token = None;
        for pair in params.split('&') {
            if let Some(v) = pair.strip_prefix("url=") {
                url = Some(strict_percent_decode(v)?);
            } else if let Some(v) = pair.strip_prefix("token=") {
                token = Some(v);
            }
        }
        (url?, token?)
    } else {
        let (base_part, fragment) = trimmed.split_once('#')?;
        let token = fragment
            .strip_prefix('#')
            .unwrap_or(fragment)
            .split('&')
            .find_map(|pair| pair.strip_prefix("token="))?;
        (base_part.to_owned(), token)
    };
    let base_trimmed = base_raw.trim();
    if base_trimmed.chars().any(|c| c.is_control() || c.is_whitespace()) {
        return None;
    }
    let (scheme, after_scheme) = base_trimmed.split_once("://")?;
    if !scheme.eq_ignore_ascii_case("http") && !scheme.eq_ignore_ascii_case("https") {
        return None;
    }
    let authority = after_scheme.trim_end_matches('/');
    if authority.contains(['/', '?', '#', '\\', '@']) {
        return None;
    }
    let base_url = normalize_address(base_trimmed).ok()?;
    let decoded_token = strict_percent_decode(raw_token)?;
    if decoded_token.is_empty() || decoded_token.chars().any(|c| c.is_control() || c.is_whitespace()) {
        return None;
    }
    Some(crate::client::ConnectionConfig { base_url, token: Some(decoded_token) })
}

fn strict_percent_decode(raw: &str) -> Option<String> {
    let bytes = raw.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' {
            let hi = (bytes.get(i + 1).copied()? as char).to_digit(16)?;
            let lo = (bytes.get(i + 2).copied()? as char).to_digit(16)?;
            out.push(((hi << 4) | lo) as u8);
            i += 3;
        } else {
            out.push(bytes[i]);
            i += 1;
        }
    }
    String::from_utf8(out).ok()
}

fn percent_encode(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    for byte in raw.bytes() {
        let unreserved = byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.' | b'~');
        if unreserved {
            out.push(char::from(byte));
        } else {
            use std::fmt::Write as _;
            let _ = write!(out, "%{byte:02X}");
        }
    }
    out
}

/// The fragment left after removing `token=` from it, or `None` when nothing else remains.
pub fn fragment_without_token(fragment: &str) -> Option<String> {
    let body = fragment.strip_prefix('#').unwrap_or(fragment);
    let rest: Vec<&str> = body
        .split('&')
        .filter(|pair| !pair.is_empty() && !pair.starts_with("token="))
        .collect();
    (!rest.is_empty()).then(|| format!("#{}", rest.join("&")))
}

fn percent_decode(raw: &str) -> String {
    let bytes = raw.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        let hex = |b: u8| (b as char).to_digit(16).map(|d| d as u8);
        if bytes[i] == b'%'
            && i + 2 < bytes.len()
            && let (Some(hi), Some(lo)) = (hex(bytes[i + 1]), hex(bytes[i + 2]))
        {
            out.push(hi << 4 | lo);
            i += 3;
            continue;
        }
        out.push(if bytes[i] == b'+' { b' ' } else { bytes[i] });
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

/// What the native app keeps between launches so it reconnects on its own.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SavedConnection {
    pub url: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub token: Option<String>,
}

impl std::fmt::Debug for SavedConnection {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SavedConnection")
            .field("url", &self.url)
            .field("token", &self.token.as_ref().map(|_| "[REDACTED]"))
            .finish()
    }
}

impl SavedConnection {
    /// Serialises for the connection file.
    pub fn to_file_text(&self) -> String {
        let mut text = serde_json::to_string_pretty(self).unwrap_or_default();
        text.push('\n');
        text
    }

    /// Parses the connection file; a damaged or foreign file is treated as absent.
    pub fn from_file_text(text: &str) -> Option<Self> {
        let parsed: Self = serde_json::from_str(text).ok()?;
        let url = normalize_address(&parsed.url).ok()?;
        Some(Self {
            url,
            token: parsed.token.filter(|t| !t.trim().is_empty()),
        })
    }
}

/// Name of the connection file inside the app's config directory.
pub const CONNECTION_FILE: &str = "connection.json";

/// Name of the preferences file, kept beside the connection file. It is separate so signing
/// out (which removes the connection) keeps the household's display choices.
pub const PREFERENCES_FILE: &str = "preferences.json";

/// Display choices that belong to this app, not to any one hub.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Preferences {
    /// `"celsius"` or `"fahrenheit"`; absent means Fahrenheit.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub temperature_unit: Option<String>,
    /// `"dark"` or `"light"`; absent means dark. The web page reads it too, so its loading
    /// cover is drawn in the same colours before the app starts.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub theme: Option<String>,
}

impl Preferences {
    /// Serialises for the preferences file (or the web's local storage).
    pub fn to_file_text(&self) -> String {
        let mut text = serde_json::to_string_pretty(self).unwrap_or_default();
        text.push('\n');
        text
    }

    /// Parses the preferences file; a damaged file reads as the defaults.
    pub fn from_file_text(text: &str) -> Self {
        serde_json::from_str(text).unwrap_or_default()
    }

    /// `true` when the person chose the light appearance.
    pub fn light(&self) -> bool {
        self.theme.as_deref() == Some("light")
    }
}

/// The per-user directory the native app keeps its connection in.
///
/// `$XDG_CONFIG_HOME/wrath` when set; otherwise `~/Library/Application Support/Wrath` on macOS,
/// `%APPDATA%\Wrath` on Windows and `~/.config/wrath` elsewhere. `env` looks up a variable so
/// the rule can be tested without touching the process environment.
pub fn config_dir(os: &str, env: impl Fn(&str) -> Option<String>) -> Option<PathBuf> {
    let non_empty = |key: &str| env(key).filter(|v| !v.trim().is_empty());
    if let Some(xdg) = non_empty("XDG_CONFIG_HOME") {
        return Some(PathBuf::from(xdg).join("wrath"));
    }
    match os {
        "macos" | "ios" => non_empty("HOME")
            .map(|home| PathBuf::from(home).join("Library/Application Support/Wrath")),
        "windows" => non_empty("APPDATA").map(|dir| PathBuf::from(dir).join("Wrath")),
        _ => non_empty("HOME").map(|home| PathBuf::from(home).join(".config/wrath")),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_theme_is_kept_with_the_preferences() {
        let light = Preferences { temperature_unit: None, theme: Some("light".to_owned()) };
        let text = light.to_file_text();
        assert!(text.contains("\"theme\": \"light\""), "index.html reads this key: {text}");
        assert!(Preferences::from_file_text(&text).light());
        assert!(!Preferences::default().light(), "dark unless chosen");
        assert!(!Preferences::from_file_text("{ not json").light());
    }

    #[test]
    fn addresses_are_normalised_or_refused() {
        assert_eq!(
            normalize_address(" http://127.0.0.1:8787/ ").unwrap(),
            "http://127.0.0.1:8787"
        );
        assert_eq!(
            normalize_address("hub.local:8787").unwrap(),
            "http://hub.local:8787"
        );
        assert_eq!(
            normalize_address("HTTPS://hub.example").unwrap(),
            "HTTPS://hub.example"
        );
        assert_eq!(normalize_address(""), Err(HubError::BadAddress));
        assert_eq!(normalize_address("ftp://hub"), Err(HubError::BadAddress));
        assert_eq!(normalize_address("http://"), Err(HubError::BadAddress));
        assert_eq!(normalize_address("hub local"), Err(HubError::BadAddress));
        assert_eq!(display_host("http://127.0.0.1:8787"), "127.0.0.1:8787");
    }

    #[test]
    fn reconnect_backs_off_from_one_second_to_thirty() {
        let delays: Vec<u64> = (0..8).map(reconnect_delay_ms).collect();
        assert_eq!(
            delays,
            [1_000, 2_000, 4_000, 8_000, 16_000, 30_000, 30_000, 30_000]
        );
        assert_eq!(reconnect_delay_ms(u32::MAX), RECONNECT_MAX_MS);
    }

    #[test]
    fn sign_in_fragment_yields_the_token_once() {
        assert_eq!(
            token_from_fragment("#token=abc123").as_deref(),
            Some("abc123")
        );
        assert_eq!(
            token_from_fragment("#view=home&token=a%2Bb%3D").as_deref(),
            Some("a+b=")
        );
        assert_eq!(token_from_fragment("#token="), None);
        assert_eq!(token_from_fragment(""), None);
        assert_eq!(fragment_without_token("#token=abc"), None);
        assert_eq!(
            fragment_without_token("#view=home&token=abc").as_deref(),
            Some("#view=home")
        );
    }

    #[test]
    fn saved_connection_round_trips_and_rejects_damage() {
        let saved = SavedConnection {
            url: "http://127.0.0.1:8787".to_owned(),
            token: Some("t0k".to_owned()),
        };
        assert_eq!(
            SavedConnection::from_file_text(&saved.to_file_text()),
            Some(saved.clone())
        );
        assert!(
            !format!("{saved:?}").contains("t0k"),
            "Debug must not print the token"
        );
        assert_eq!(SavedConnection::from_file_text("not json"), None);
        assert_eq!(
            SavedConnection::from_file_text(r#"{"url":"ftp://x"}"#),
            None
        );
        assert_eq!(
            SavedConnection::from_file_text(r#"{"url":"hub.local:8787","token":"  "}"#),
            Some(SavedConnection {
                url: "http://hub.local:8787".to_owned(),
                token: None,
            })
        );
    }

    #[test]
    fn config_dir_follows_each_platform() {
        let env = |pairs: &'static [(&'static str, &'static str)]| {
            move |key: &str| {
                pairs
                    .iter()
                    .find(|(k, _)| *k == key)
                    .map(|(_, v)| (*v).to_owned())
            }
        };
        assert_eq!(
            config_dir("macos", env(&[("HOME", "/h")])),
            Some(PathBuf::from("/h/Library/Application Support/Wrath"))
        );
        assert_eq!(
            config_dir("ios", env(&[("HOME", "/h")])),
            Some(PathBuf::from("/h/Library/Application Support/Wrath"))
        );
        assert_eq!(
            config_dir("linux", env(&[("HOME", "/h")])),
            Some(PathBuf::from("/h/.config/wrath"))
        );
        assert_eq!(
            config_dir("linux", env(&[("HOME", "/h"), ("XDG_CONFIG_HOME", "/x")])),
            Some(PathBuf::from("/x/wrath"))
        );
        assert_eq!(
            config_dir("windows", env(&[("APPDATA", "C:/a")])),
            Some(PathBuf::from("C:/a/Wrath"))
        );
        assert_eq!(config_dir("linux", env(&[])), None);
    }

    #[test]
    fn parse_connect_link_accepts_sign_in_and_wrath_links_and_rejects_junk() {
        let link = connect_link("http://192.0.2.10:8787/", "tok+1/2=3");
        let parsed = parse_connect_link(&link).expect("round-trip");
        assert_eq!(parsed.base_url, "http://192.0.2.10:8787");
        assert_eq!(parsed.token.as_deref(), Some("tok+1/2=3"));

        let deep = parse_connect_link("wrath://connect#url=https%3A%2F%2Fhub.example%2F&token=abc")
            .expect("deep link");
        assert_eq!(deep.base_url, "https://hub.example");
        assert_eq!(deep.token.as_deref(), Some("abc"));

        let deep_q = parse_connect_link("wrath://connect?url=http%3A%2F%2F192.0.2.10%3A8787&token=xyz")
            .expect("query deep link");
        assert_eq!(deep_q.base_url, "http://192.0.2.10:8787");
        assert_eq!(deep_q.token.as_deref(), Some("xyz"));

        assert!(parse_connect_link("not a link").is_none());
        assert!(parse_connect_link("http://192.0.2.10:8787/").is_none());
        assert!(parse_connect_link("http://192.0.2.10:8787/#token=").is_none());
        assert!(parse_connect_link("http://192.0.2.10:8787/extra#token=abc").is_none());
        assert!(parse_connect_link("ftp://192.0.2.10/#token=abc").is_none());
        assert!(parse_connect_link("wrath://other#url=http://192.0.2.10:8787&token=abc").is_none());
        assert!(parse_connect_link("http://192.0.2.1@evil.example/#token=abc").is_none());
        assert!(parse_connect_link("wrath://connect#url=http%3A%2F%2F192.0.2.10%23evil&token=abc").is_none());
        assert!(parse_connect_link("wrath://connect#url=http%3A%2F%2F192.0.2.10%5Cevil&token=abc").is_none());
        assert!(parse_connect_link("wrath://connect#url=http%3A%2F%2F192.0.2.10%2Fextra&token=abc").is_none());
        assert!(parse_connect_link("http://192.0.2.10:8787/#token=bad%0D%0A").is_none());
        assert!(parse_connect_link("http://192.0.2.10:8787/#token=bad%00").is_none());
        assert!(parse_connect_link("http://192.0.2.10:8787/#token=%FF").is_none());
        assert!(parse_connect_link("http://192.0.2.10:8787/#token=%2").is_none());
    }
}
