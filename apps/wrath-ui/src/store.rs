//! Where the connection lives between launches, and the wall clock.
//!
//! - Native: `connection.json` in the per-user config directory ([`crate::connection::config_dir`]),
//!   written with mode 0600. `WRATH_URL` / `WRATH_TOKEN` override it for one run.
//! - Web: the page's own origin is the hub; the access token comes from a one-time
//!   `#token=` sign-in link, is kept in `localStorage`. The page's first script takes the
//!   fragment out of the address bar before anything else runs (web/index.html), so it is not
//!   bookmarked, shared or kept in history while the app loads.

use crate::client::ConnectionConfig;
use crate::connection::{Preferences, SavedConnection};
#[cfg(not(target_arch = "wasm32"))]
use crate::connection::{CONNECTION_FILE, PREFERENCES_FILE, config_dir, normalize_address};

/// What a launch starts with.
pub struct Startup {
    /// The connection to open, or `None` to show the Connect screen.
    pub config: Option<ConnectionConfig>,
    /// `true` when `WRATH_URL` / `WRATH_TOKEN` chose it; such a connection is never saved.
    pub from_env: bool,
}

/// Resolves the connection to open on launch.
pub fn startup() -> Startup {
    #[cfg(not(target_arch = "wasm32"))]
    let from_env = ["WRATH_URL", "WRATH_TOKEN"]
        .iter()
        .any(|key| std::env::var(key).is_ok_and(|v| !v.trim().is_empty()));
    #[cfg(target_arch = "wasm32")]
    let from_env = false;
    Startup {
        config: startup_connection(),
        from_env,
    }
}

fn startup_connection() -> Option<ConnectionConfig> {
    #[cfg(not(target_arch = "wasm32"))]
    {
        let env = |key: &str| {
            std::env::var(key)
                .ok()
                .map(|v| v.trim().to_owned())
                .filter(|v| !v.is_empty())
        };
        let env_url = env("WRATH_URL").and_then(|u| normalize_address(&u).ok());
        let env_token = env("WRATH_TOKEN");
        if env_url.is_some() || env_token.is_some() {
            let saved = load();
            return Some(ConnectionConfig {
                base_url: env_url
                    .or_else(|| saved.as_ref().map(|s| s.url.clone()))
                    .unwrap_or_else(|| crate::connection::DEFAULT_HUB_URL.to_owned()),
                token: env_token.or_else(|| saved.and_then(|s| s.token)),
            });
        }
        load().map(|saved| ConnectionConfig {
            base_url: saved.url,
            token: saved.token,
        })
    }
    #[cfg(target_arch = "wasm32")]
    {
        let origin = web::origin()?;
        let token = web::take_fragment_token().or_else(|| load().and_then(|s| s.token))?;
        save(&SavedConnection {
            url: origin.clone(),
            token: Some(token.clone()),
        })
        .ok();
        Some(ConnectionConfig {
            base_url: origin,
            token: Some(token),
        })
    }
}

/// A `#token=` sign-in link opened while the app is already running (web only): the page's
/// own hub with the new token, saved for the next visit. The fragment is removed.
pub fn take_sign_in_link() -> Option<ConnectionConfig> {
    #[cfg(target_arch = "wasm32")]
    {
        let origin = web::origin()?;
        let token = web::take_fragment_token()?;
        save(&SavedConnection {
            url: origin.clone(),
            token: Some(token.clone()),
        })
        .ok();
        Some(ConnectionConfig {
            base_url: origin,
            token: Some(token),
        })
    }
    #[cfg(not(target_arch = "wasm32"))]
    {
        None
    }
}

/// `true` when the hub's address is fixed by where the app was loaded from (the web app).
pub fn address_is_fixed() -> bool {
    #[cfg(target_arch = "wasm32")]
    {
        web::origin().is_some()
    }
    #[cfg(not(target_arch = "wasm32"))]
    {
        false
    }
}

/// The address the Connect screen starts with.
pub fn suggested_address() -> String {
    #[cfg(target_arch = "wasm32")]
    if let Some(origin) = web::origin() {
        return origin;
    }
    load()
        .map(|s| s.url)
        .unwrap_or_else(|| crate::connection::DEFAULT_HUB_URL.to_owned())
}

/// Sample the time and the offset together on launch and on live messages, including
/// countdown ticks. The demo keeps its own fixed instant.
pub(crate) fn refresh_clock(s: &mut crate::state::State) {
    #[cfg(not(target_arch = "wasm32"))]
    let (ms, offset) = {
        let now = chrono::Local::now();
        (now.timestamp_millis().max(0) as u64, now.offset().local_minus_utc() / 60)
    };
    #[cfg(target_arch = "wasm32")]
    let (ms, offset) = {
        let now = js_sys::Date::new_0();
        (now.get_time() as u64, -(now.get_timezone_offset() as i32))
    };
    if !s.connection.is_demo() {
        s.clock_ms = ms;
    }
    s.utc_offset_minutes = offset;
}

/// Reads the saved connection, if there is a readable one.
pub fn load() -> Option<SavedConnection> {
    #[cfg(not(target_arch = "wasm32"))]
    {
        let path = native_dir()?.join(CONNECTION_FILE);
        let text = std::fs::read_to_string(path).ok()?;
        SavedConnection::from_file_text(&text)
    }
    #[cfg(target_arch = "wasm32")]
    {
        web::storage()?
            .get_item(web::STORAGE_KEY)
            .ok()
            .flatten()
            .and_then(|text| SavedConnection::from_file_text(&text))
    }
}

/// Saves `conn` so the next launch reconnects without asking.
pub fn save(conn: &SavedConnection) -> Result<(), String> {
    #[cfg(not(target_arch = "wasm32"))]
    {
        let dir = native_dir().ok_or("no home directory")?;
        native::write_private(&dir, CONNECTION_FILE, conn.to_file_text().as_bytes())
            .map_err(|e| e.to_string())
    }
    #[cfg(target_arch = "wasm32")]
    {
        web::storage()
            .ok_or_else(|| "no storage".to_owned())?
            .set_item(web::STORAGE_KEY, &conn.to_file_text())
            .map_err(|_| "storage refused".to_owned())
    }
}

/// Removes the saved connection (sign out).
pub fn forget() {
    #[cfg(not(target_arch = "wasm32"))]
    if let Some(dir) = native_dir() {
        let _ = std::fs::remove_file(dir.join(CONNECTION_FILE));
    }
    #[cfg(target_arch = "wasm32")]
    if let Some(storage) = web::storage() {
        let _ = storage.remove_item(web::STORAGE_KEY);
    }
}

/// Reads the display preferences (defaults when none were saved).
pub fn load_preferences() -> Preferences {
    #[cfg(not(target_arch = "wasm32"))]
    {
        native_dir()
            .and_then(|dir| std::fs::read_to_string(dir.join(PREFERENCES_FILE)).ok())
            .map(|text| Preferences::from_file_text(&text))
            .unwrap_or_default()
    }
    #[cfg(target_arch = "wasm32")]
    {
        web::storage()
            .and_then(|s| s.get_item(web::PREFERENCES_KEY).ok().flatten())
            .map(|text| Preferences::from_file_text(&text))
            .unwrap_or_default()
    }
}

/// Saves the display preferences beside the connection (native) or in local storage (web).
pub fn save_preferences(prefs: &Preferences) -> Result<(), String> {
    #[cfg(not(target_arch = "wasm32"))]
    {
        let dir = native_dir().ok_or("no home directory")?;
        native::write_private(&dir, PREFERENCES_FILE, prefs.to_file_text().as_bytes())
            .map_err(|e| e.to_string())
    }
    #[cfg(target_arch = "wasm32")]
    {
        web::storage()
            .ok_or_else(|| "no storage".to_owned())?
            .set_item(web::PREFERENCES_KEY, &prefs.to_file_text())
            .map_err(|_| "storage refused".to_owned())
    }
}

#[cfg(not(target_arch = "wasm32"))]
fn native_dir() -> Option<std::path::PathBuf> {
    config_dir(std::env::consts::OS, |key| std::env::var(key).ok())
}

#[cfg(not(target_arch = "wasm32"))]
mod native {
    use std::fs;
    use std::io::{self, Write as _};
    use std::path::Path;

    /// Writes `bytes` to `dir/name` readable only by the current user, replacing it atomically.
    pub fn write_private(dir: &Path, name: &str, bytes: &[u8]) -> io::Result<()> {
        fs::create_dir_all(dir)?;
        let tmp = dir.join(format!(".{name}.tmp"));
        let mut options = fs::OpenOptions::new();
        options.write(true).create(true).truncate(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt as _;
            options.mode(0o600);
        }
        let mut file = options.open(&tmp)?;
        #[cfg(unix)]
        {
            // `mode` only applies when the file is created; tighten a leftover temp file too.
            use std::os::unix::fs::PermissionsExt as _;
            file.set_permissions(fs::Permissions::from_mode(0o600))?;
        }
        file.write_all(bytes)?;
        file.sync_all()?;
        drop(file);
        fs::rename(&tmp, dir.join(name))
    }

    #[cfg(all(test, unix))]
    mod tests {
        use std::os::unix::fs::PermissionsExt as _;

        #[test]
        fn the_connection_file_is_private_to_the_user() {
            let dir = std::env::temp_dir().join(format!("wrath-ui-store-{}", std::process::id()));
            let _ = std::fs::remove_dir_all(&dir);
            super::write_private(&dir, "connection.json", b"{}").expect("write");
            let path = dir.join("connection.json");
            // Rewriting an existing file keeps it private.
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o644)).expect("chmod");
            super::write_private(&dir, "connection.json", b"{\"url\":\"x\"}").expect("rewrite");
            let mode = std::fs::metadata(&path).expect("meta").permissions().mode() & 0o777;
            assert_eq!(mode, 0o600);
            assert_eq!(
                std::fs::read_to_string(&path).expect("read"),
                "{\"url\":\"x\"}"
            );
            let _ = std::fs::remove_dir_all(&dir);
        }
    }
}

#[cfg(target_arch = "wasm32")]
mod web {
    use crate::connection::{fragment_without_token, token_from_fragment};

    pub const STORAGE_KEY: &str = "wrath.connection";
    pub const PREFERENCES_KEY: &str = "wrath.preferences";

    pub fn origin() -> Option<String> {
        web_sys::window()?
            .location()
            .origin()
            .ok()
            .filter(|o| o.starts_with("http://") || o.starts_with("https://"))
    }

    pub fn storage() -> Option<web_sys::Storage> {
        web_sys::window()?.local_storage().ok().flatten()
    }

    /// Where the page's first script keeps a sign-in link's `#token=` once it has taken it out
    /// of the address bar (web/index.html), until the app takes it: this key in local storage,
    /// or this property of the window when the page has no storage.
    const SIGN_IN_LINK_KEY: &str = "wrath.signInLink";
    const SIGN_IN_LINK_PROPERTY: &str = "wrathSignInLink";

    /// Reads `#token=` once: from where the page's first script put it, or (a page without
    /// that script) from the address bar, removing it from there and from the history entry.
    pub fn take_fragment_token() -> Option<String> {
        let window = web_sys::window()?;
        if let Some(storage) = storage()
            && let Ok(Some(link)) = storage.get_item(SIGN_IN_LINK_KEY)
        {
            let _ = storage.remove_item(SIGN_IN_LINK_KEY);
            return token_from_fragment(&link);
        }
        let key = wasm_bindgen::JsValue::from_str(SIGN_IN_LINK_PROPERTY);
        if let Some(link) = js_sys::Reflect::get(&window, &key).ok().and_then(|v| v.as_string()) {
            let _ = js_sys::Reflect::delete_property(&window, &key);
            return token_from_fragment(&link);
        }
        let location = window.location();
        let hash = location.hash().ok()?;
        let token = token_from_fragment(&hash)?;
        let rest = fragment_without_token(&hash).unwrap_or_default();
        let clean = format!(
            "{}{}{}",
            location.pathname().unwrap_or_default(),
            location.search().unwrap_or_default(),
            rest
        );
        if let Ok(history) = window.history() {
            let _ = history.replace_state_with_url(&wasm_bindgen::JsValue::NULL, "", Some(&clean));
        }
        Some(token)
    }
}
