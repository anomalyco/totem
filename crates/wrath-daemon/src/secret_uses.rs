//! Every saved password or key (`secret://...`) the configuration uses, and the vault name the
//! hub reads it under.
//!
//! A secret in the vault is saved for one integration: `wrathd vault seal-secret --adapter
//! /adapters/<owner> --name <name>`. Which owner an integration reads depends on how it runs:
//!
//! - an integration with one part per device (Tuya, Meross, Shelly, TP-Link and the others)
//!   reads each device's key as that device: `/adapters/<the device's name>`;
//! - an integration that runs once reads its keys as itself: `/adapters/<its name setting>`;
//! - the fields the hub resolves before an integration starts (Hue's key, the MQTT password and
//!   the like) are read as the integration (`/adapters/hue`), or as the owner a
//!   `secret://adapters/<owner>/<name>` handle names.
//!
//! `wrathd check` uses this to say which integrations will not start because a secret is not
//! saved, or is saved for another owner, and `wrathd vault seal-secret` uses it to save a
//! secret where the hub reads it.

use crate::config::DaemonConfig;

/// One `secret://` value in an enabled part of the configuration.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SecretUse {
    /// The integration's section, for example `tuya`.
    pub section: String,
    /// The setting, in the words `check` prints, for example `devices "fan" secret_handle`.
    pub setting: String,
    /// The value as written, for example `secret://tuya_fan_key`.
    pub handle: String,
    /// The vault owner the hub reads it as, for example `/adapters/fan`.
    pub owner: String,
    /// The secret's name in the vault, for example `tuya_fan_key`.
    pub name: String,
    /// The device's address, when the setting belongs to one device.
    pub host: Option<String>,
    /// How the secret is saved: as a password, key or token, or as an OAuth sign-in.
    pub saved_as: SavedAs,
}

/// How a secret is saved in the vault.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum SavedAs {
    /// `wrathd vault seal-secret`, with the kind the setting's name implies.
    #[default]
    Secret,
    /// `wrathd vault seal-secret --kind bearer-token`.
    BearerToken,
    /// `wrathd vault seal-oauth`: a sign-in the hub renews itself.
    OAuth,
}

impl SecretUse {
    /// The command that saves this secret where the hub reads it.
    pub fn seal_command(&self) -> String {
        if self.saved_as == SavedAs::OAuth {
            return format!(
                "wrathd vault seal-oauth --adapter {} --name {} --token-url <token address> --allowed-host {}",
                self.owner,
                self.name,
                self.host.as_deref().filter(|host| !host.is_empty()).unwrap_or("<service address>")
            );
        }
        format!(
            "wrathd vault seal-secret --adapter {} --name {} --kind {} --allowed-host {}",
            self.owner,
            self.name,
            self.kind(),
            self.host.as_deref().filter(|host| !host.is_empty()).unwrap_or("<device address>")
        )
    }

    /// The `--kind` of secret the setting holds: an application or API key, a token, or a
    /// password (a device's local key and certificates are saved as one too).
    fn kind(&self) -> &'static str {
        if self.saved_as == SavedAs::BearerToken {
            return "bearer-token";
        }
        let setting = self.setting.to_ascii_lowercase();
        if setting.contains("application_key") || setting.contains("api_key") {
            "api-key"
        } else if setting.contains("token") {
            "bearer-token"
        } else {
            "password"
        }
    }
}

/// Splits a hub-resolved handle: `secret://adapters/<owner>/<name>` names its owner, anything
/// else is read as `default_owner`.
fn hub_resolved(rest: &str, default_owner: &str) -> (String, String) {
    match rest
        .strip_prefix("adapters/")
        .and_then(|after| after.split_once('/'))
    {
        Some((owner, name)) => (format!("/adapters/{owner}"), name.to_string()),
        None => (default_owner.to_string(), rest.to_string()),
    }
}

/// Notifications read `secret://<name>` as `/adapters/notify`, `secret://<scope>/<name>` as
/// `/adapters/<scope>` and `secret://adapters/<owner>/<name>` as `/adapters/<owner>`.
fn notify_owner(rest: &str) -> (String, String) {
    if let Some((owner, name)) = rest.strip_prefix("adapters/").and_then(|a| a.split_once('/')) {
        return (format!("/adapters/{}", owner.trim_matches('/')), name.to_string());
    }
    match rest.split_once('/') {
        Some((scope, name)) => (format!("/adapters/{}", scope.trim_matches('/')), name.to_string()),
        None => ("/adapters/notify".to_string(), rest.to_string()),
    }
}

struct Collector(Vec<SecretUse>);

impl Collector {
    /// A value the integration's own part reads from the vault as `/adapters/<adapter>`.
    fn flat(&mut self, section: &'static str, setting: String, value: Option<&str>, adapter: &str, host: Option<&str>) {
        self.flat_as(section, setting, value, adapter, host, SavedAs::Secret);
    }

    /// [`Self::flat`], saved as `saved_as` says.
    fn flat_as(
        &mut self,
        section: &'static str,
        setting: String,
        value: Option<&str>,
        adapter: &str,
        host: Option<&str>,
        saved_as: SavedAs,
    ) {
        let Some(handle) = value.map(str::trim).filter(|v| v.starts_with("secret://")) else {
            return;
        };
        let name = handle.trim_start_matches("secret://").to_string();
        self.0.push(SecretUse {
            section: section.into(),
            setting,
            handle: handle.to_string(),
            owner: format!("/adapters/{}", adapter.trim()),
            name,
            host: host.map(str::to_string),
            saved_as,
        });
    }

    /// A value the hub reads before the integration starts.
    fn hub(&mut self, section: &'static str, setting: &str, value: Option<&str>, default_owner: &str) {
        let Some(handle) = value.map(str::trim).filter(|v| v.starts_with("secret://")) else {
            return;
        };
        let (owner, name) = hub_resolved(handle.trim_start_matches("secret://"), default_owner);
        self.0.push(SecretUse {
            section: section.into(),
            setting: setting.to_string(),
            handle: handle.to_string(),
            owner,
            name,
            host: None,
            saved_as: SavedAs::Secret,
        });
    }
}

/// Every `secret://` value in the enabled parts of `config`, with where the hub reads it.
pub fn secret_uses(config: &DaemonConfig) -> Vec<SecretUse> {
    inspect(config).0
}

/// A single scan gives check both the validated vault uses and invalid driver sections.
#[allow(clippy::too_many_lines)]
pub(crate) fn inspect(config: &DaemonConfig) -> (Vec<SecretUse>, Vec<(String, String)>) {
    let registry = crate::driver::IntegrationRegistry::configured(config);
    let mut errors = Vec::new();
    let mut c = Collector(Vec::new());
    for (id, section) in &config.integrations {
        if !section.enabled {
            continue;
        }
        let Some(driver) = registry.get(id) else {
            errors.push((id.clone(), format!("The integration {id} could not be loaded.")));
            continue;
        };
        match driver.validate(section) {
            Ok(settings) => c.0.extend(driver.secret_uses(&settings)),
            Err(problem) => errors.push((id.clone(), problem)),
        }
    }
    macro_rules! on {
        ($field:ident) => {
            config.$field.as_ref().filter(|section| section.enabled)
        };
    }
    let quoted = |label: &str, name: &str| format!("{label} \"{}\"", name.trim());

    if let Some(s) = on!(ha_bridge) {
        c.hub("ha_bridge", "token", Some(&s.token), "/adapters/ha-bridge");
    }
    if let Some(s) = on!(hue) {
        c.hub("hue", "application_key", Some(&s.application_key), "/adapters/hue");
        c.hub("hue", "pinned_ca_secret", s.pinned_ca_secret.as_deref(), "/adapters/hue");
    }
    if let Some(s) = on!(lutron) {
        c.hub("lutron", "ca_cert_secret", s.ca_cert_secret.as_deref(), "/adapters/lutron");
        c.hub("lutron", "client_cert_secret", s.client_cert_secret.as_deref(), "/adapters/lutron");
        c.hub("lutron", "client_key_secret", s.client_key_secret.as_deref(), "/adapters/lutron");
    }
    if let Some(s) = on!(homekit) {
        c.hub("homekit", "setup_code", Some(&s.setup_code), "/adapters/homekit");
    }
    for controller in config.all_homekit_controllers().into_iter().filter(|s| s.enabled) {
        c.hub(
            "homekit_controller",
            "setup_code",
            controller.setup_code.as_deref(),
            "/adapters/homekit-controller",
        );
    }
    if let Some(s) = on!(mqtt) {
        c.hub("mqtt", "password", s.password.as_deref(), "/adapters/mqtt");
    }
    if let Some(s) = on!(esphome) {
        c.hub("esphome", "encryption_key", s.encryption_key.as_deref(), "/adapters/esphome");
    }
    if let Some(s) = on!(zigbee) {
        if s.mode == crate::config::ZigbeeMode::Z2m {
            c.hub("zigbee", "password", s.password.as_deref(), "/adapters/zigbee");
        }
    }
    if let Some(s) = on!(aladdin) {
        use wrath_adapter_aladdin::host::{api_mode_from_config, ADAPTER_NAME};
        use wrath_adapter_aladdin::AladdinApiMode;
        // The adapter runs as /adapters/aladdin and reads each handle under its bare name; the
        // Genie modes read the sign-in `wrathd vault seal-oauth` saves, the placeholder REST
        // surface a plain token.
        let host = url::Url::parse(s.api_base_url.trim())
            .ok()
            .and_then(|url| url.host_str().map(|host| host.trim_matches(['[', ']']).to_string()));
        let sign_in = match api_mode_from_config(&s.api_mode) {
            Some(AladdinApiMode::GenieOAuth2 | AladdinApiMode::GenieMobile) => SavedAs::OAuth,
            _ => SavedAs::BearerToken,
        };
        c.flat_as("aladdin", "secret_handle".into(), Some(&s.secret_handle), ADAPTER_NAME, host.as_deref(), sign_in);
        c.flat("aladdin", "api_key_secret_handle".into(), s.api_key_secret_handle.as_deref(), ADAPTER_NAME, host.as_deref());
    }
    if let Some(s) = on!(presence) {
        for (person, key) in &s.webhook_secrets {
            c.hub("presence", &format!("webhook_secrets.{person}"), Some(key), "/adapters/presence");
        }
    }
    if let Some(s) = on!(notify) {
        for channel in &s.channels {
            for (label, value) in [
                ("secret_handle", channel.secret_handle.as_deref()),
                ("user_secret_handle", channel.user_secret_handle.as_deref()),
            ] {
                let Some(handle) = value.map(str::trim).filter(|v| v.starts_with("secret://")) else {
                    continue;
                };
                let (owner, name) = notify_owner(handle.trim_start_matches("secret://"));
                c.0.push(SecretUse {
                    section: "notify".into(),
                    setting: format!("{} {label}", quoted("channels", &channel.name)),
                    handle: handle.to_string(),
                    owner,
                    name,
                    host: None,
                    saved_as: SavedAs::Secret,
                });
            }
        }
    }
    if let Some(s) = on!(camera) {
        for camera in &s.cameras {
            let adapter = camera.adapter_name();
            let label = quoted("cameras", adapter);
            c.hub("camera", &format!("{label} password"), camera.password.as_deref(), &format!("/adapters/{adapter}"));
            c.flat("camera", format!("{label} secret_handle"), camera.secret_handle.as_deref(), adapter, None);
        }
    }
    macro_rules! per_device {
        ($section:ident, $list:ident, $label:literal, $field:ident) => {
            if let Some(s) = on!($section) {
                for device in &s.$list {
                    c.flat(
                        stringify!($section),
                        format!("{} {}", quoted($label, &device.name), stringify!($field)),
                        device.$field.as_deref(),
                        &device.name,
                        Some(device.host.trim()),
                    );
                }
            }
        };
    }
    if let Some(s) = on!(shelly) {
        for device in &s.devices {
            c.flat("shelly", format!("{} secret_handle", quoted("devices", &device.name)), device.secret_handle.as_deref(), &device.name, None);
        }
    }
    per_device!(tplink, devices, "devices", secret_handle);
    per_device!(tuya, devices, "devices", secret_handle);
    per_device!(frigate, sources, "sources", secret_handle);
    per_device!(solar, devices, "devices", secret_handle);
    per_device!(ev, chargers, "chargers", secret_handle);
    per_device!(irrigation, controllers, "controllers", secret_handle);
    per_device!(sonoff, devices, "devices", secret_handle);
    per_device!(meross, devices, "devices", secret_handle);
    per_device!(bambu, printers, "printers", access_code_handle);
    per_device!(hvac, controllers, "controllers", secret_handle);
    if let Some(s) = on!(media) {
        c.flat("media", "secret_handle".into(), s.secret_handle.as_deref(), &s.name, None);
    }
    if let Some(s) = on!(calendar) {
        c.flat("calendar", "secret_handle".into(), s.secret_handle.as_deref(), &s.name, None);
    }
    if let Some(s) = on!(unifi) {
        c.flat("unifi", "secret_handle".into(), s.secret_handle.as_deref(), &s.name, None);
    }
    if let Some(s) = on!(nest) {
        c.flat_as("nest", "secret_handle".into(), Some(&s.secret_handle), &s.name, None, SavedAs::OAuth);
    }
    if let Some(s) = on!(appletv) {
        for device in &s.devices {
            c.flat("appletv", format!("{} secret_handle", quoted("devices", &device.host)), device.secret_handle.as_deref(), &s.name, Some(device.host.trim()));
        }
    }
    if let Some(s) = on!(tv) {
        for television in &s.televisions {
            // A Vidaa television's pairing is written by the hub when the television is paired,
            // so it is not something to save beforehand.
            let paired_later = wrath_adapter_tv::TvDialect::from_word(television.dialect.trim())
                == Some(wrath_adapter_tv::TvDialect::Vidaa);
            if !paired_later {
                c.flat("tv", format!("{} secret_handle", quoted("televisions", &television.host)), television.secret_handle.as_deref(), &s.name, Some(television.host.trim()));
            }
            c.flat("tv", format!("{} tls_secret_handle", quoted("televisions", &television.host)), television.tls_secret_handle.as_deref(), &s.name, Some(television.host.trim()));
        }
    }
    if let Some(s) = on!(alarm) {
        for (index, user) in s.users.iter().enumerate() {
            let label = match user.name.as_deref().map(str::trim).filter(|n| !n.is_empty()) {
                Some(name) => quoted("users", name),
                None => format!("users[{index}]"),
            };
            c.flat("alarm", format!("{label} pin_secret_handle"), user.pin_secret_handle.as_deref(), &s.name, Some("127.0.0.1"));
        }
    }
    if let Some(s) = on!(http) {
        for (index, webhook) in s.webhooks.iter().enumerate() {
            c.flat("http", format!("webhooks[{index}] secret_handle"), webhook.secret_handle.as_deref(), &s.name, None);
        }
        for target in &s.poll_targets {
            c.flat("http", format!("{} secret_handle", quoted("poll_targets", &target.name)), target.secret_handle.as_deref(), &s.name, None);
        }
    }
    (c.0, errors)
}

/// Why a secret the configuration uses will not be found when its integration starts.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum NotFound {
    /// Nothing is saved under that name.
    NotSaved,
    /// Something is saved under that name, but for other owners.
    SavedFor(Vec<String>),
}

/// Looks every use up in what the vault holds (`(owner, name)` pairs), returning those the hub
/// would not find.
pub fn not_found<'a>(uses: &'a [SecretUse], saved: &[(String, String)]) -> Vec<(&'a SecretUse, NotFound)> {
    uses.iter()
        .filter_map(|wanted| {
            if saved.iter().any(|(owner, name)| *owner == wanted.owner && *name == wanted.name) {
                return None;
            }
            let others: Vec<String> = saved
                .iter()
                .filter(|(_, name)| *name == wanted.name)
                .map(|(owner, _)| owner.clone())
                .collect();
            Some((
                wanted,
                if others.is_empty() { NotFound::NotSaved } else { NotFound::SavedFor(others) },
            ))
        })
        .collect()
}

/// The sentence `check` prints for a secret the hub would not find.
pub fn explain(wanted: &SecretUse, why: &NotFound) -> (String, String) {
    let problem = match why {
        NotFound::NotSaved => format!(
            "[{}] {} uses {}, which is not saved in the vault for {}",
            wanted.section, wanted.setting, wanted.handle, wanted.owner
        ),
        NotFound::SavedFor(others) => format!(
            "[{}] {} uses {}, which is saved for {}, but the hub reads it as {}",
            wanted.section,
            wanted.setting,
            wanted.handle,
            others.join(" and "),
            wanted.owner
        ),
    };
    (problem, format!("save it with: {}", wanted.seal_command()))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn config(body: &str) -> DaemonConfig {
        DaemonConfig::from_toml_str_with_env(
            &format!("[daemon]\ndata_dir = \"/tmp/t\"\n[vault]\nenabled = true\n{body}"),
            |_| None,
        )
        .expect("valid")
    }

    /// The fix names the kind of secret the setting holds, as the page about it does.
    #[test]
    fn the_fix_names_the_kind_of_secret_the_setting_holds() {
        let api_key = SecretUse {
            section: "hue".into(),
            setting: "application_key".to_string(),
            handle: "secret://hue-key".to_string(),
            owner: "/adapters/hue".to_string(),
            name: "hue-key".to_string(),
            host: Some("192.168.1.11".to_string()),
            saved_as: SavedAs::Secret,
        };
        assert_eq!(
            api_key.seal_command(),
            "wrathd vault seal-secret --adapter /adapters/hue --name hue-key --kind api-key --allowed-host 192.168.1.11"
        );
        let token = SecretUse { setting: "access_token".to_string(), ..api_key.clone() };
        assert!(token.seal_command().contains("--kind bearer-token"), "{}", token.seal_command());
        let password = SecretUse { setting: "password".to_string(), ..api_key };
        assert!(password.seal_command().contains("--kind password"), "{}", password.seal_command());
    }

    #[test]
    fn a_per_device_key_is_read_as_the_device() {
        let config = config(
            "[tuya]\nenabled = true\n[[tuya.devices]]\nname = \"fan\"\nowned_prefix = \"/tuya/fan\"\n\
             host = \"192.168.1.95\"\ndevice_id = \"bf0123456789abcdef\"\nversion = \"3.3\"\n\
             secret_handle = \"secret://tuya_fan_key\"\n\
             dp_map = '{\"bindings\": [{\"dp\": 1, \"surface\": \"switch\", \"channel\": 0}]}'\n\
             allowed_cidrs = [\"192.168.1.95/32\"]\n",
        );
        let uses = secret_uses(&config);
        assert_eq!(uses.len(), 1, "{uses:?}");
        assert_eq!(uses[0].owner, "/adapters/fan");
        assert_eq!(uses[0].name, "tuya_fan_key");
        assert_eq!(
            uses[0].seal_command(),
            "wrathd vault seal-secret --adapter /adapters/fan --name tuya_fan_key --kind password --allowed-host 192.168.1.95"
        );
        let saved = vec![("/adapters/tuya".to_string(), "tuya_fan_key".to_string())];
        let missing = not_found(&uses, &saved);
        assert_eq!(missing[0].1, NotFound::SavedFor(vec!["/adapters/tuya".to_string()]));
        let (problem, fix) = explain(missing[0].0, &missing[0].1);
        assert!(problem.contains("saved for /adapters/tuya, but the hub reads it as /adapters/fan"), "{problem}");
        assert!(fix.contains("--adapter /adapters/fan"), "{fix}");
    }

    #[test]
    fn nest_sign_in_uses_the_oauth_vault_command() {
        let config = config("[nest]\nenabled = true\nproject_id = \"unit-project\"\n");
        let uses = secret_uses(&config);
        assert_eq!(uses.len(), 1);
        assert_eq!(uses[0].saved_as, SavedAs::OAuth);
        assert!(uses[0].seal_command().starts_with(
            "wrathd vault seal-oauth --adapter /adapters/nest --name nest-oauth "
        ));
    }

    /// The Genie sign-in is read as `/adapters/aladdin` under its bare name, and saved with
    /// `wrathd vault seal-oauth`, the command the Genie Aladdin Connect guide gives.
    #[test]
    fn the_genie_sign_in_is_read_as_aladdin_under_its_bare_name() {
        let config = config(
            "[aladdin]\nenabled = true\napi_mode = \"genie_oauth2\"\napi_base_url = \"https://api.genie.test/v1\"\n\
             api_key_secret_handle = \"secret://genie_api_key\"\nallowed_hosts = [\"api.genie.test\"]\n",
        );
        let uses = secret_uses(&config);
        assert_eq!(uses.len(), 2, "{uses:?}");
        let sign_in = &uses[0];
        assert_eq!((sign_in.owner.as_str(), sign_in.name.as_str()), ("/adapters/aladdin", "aladdin_oauth"));
        assert_eq!(
            sign_in.seal_command(),
            "wrathd vault seal-oauth --adapter /adapters/aladdin --name aladdin_oauth --token-url <token address> --allowed-host api.genie.test"
        );
        let key = &uses[1];
        assert_eq!((key.owner.as_str(), key.name.as_str()), ("/adapters/aladdin", "genie_api_key"));
        assert_eq!(
            key.seal_command(),
            "wrathd vault seal-secret --adapter /adapters/aladdin --name genie_api_key --kind api-key --allowed-host api.genie.test"
        );
        // Saved where `seal-oauth --adapter /adapters/aladdin --name aladdin_oauth` puts it, it is found.
        let saved = vec![
            ("/adapters/aladdin".to_string(), "aladdin_oauth".to_string()),
            ("/adapters/aladdin".to_string(), "genie_api_key".to_string()),
        ];
        assert!(not_found(&uses, &saved).is_empty());
    }

    /// The placeholder REST surface takes a plain token, saved with `seal-secret`.
    #[test]
    fn the_legacy_aladdin_token_is_saved_as_a_token() {
        let config = config("[aladdin]\nenabled = true\napi_base_url = \"https://127.0.0.1:8443\"\nsecret_handle = \"secret://aladdin_token\"\n");
        let uses = secret_uses(&config);
        assert_eq!(uses.len(), 1, "{uses:?}");
        assert_eq!((uses[0].owner.as_str(), uses[0].name.as_str()), ("/adapters/aladdin", "aladdin_token"));
        assert_eq!(
            uses[0].seal_command(),
            "wrathd vault seal-secret --adapter /adapters/aladdin --name aladdin_token --kind bearer-token --allowed-host 127.0.0.1"
        );
    }

    #[test]
    fn hub_resolved_handles_may_name_their_owner() {
        let config = config(
            "[hue]\nenabled = true\nbase_url = \"https://192.168.1.11\"\napplication_key = \"secret://hue-key\"\n\
             pinned_ca_secret = \"secret://adapters/hue/hue.hue.bridge_cert_pem\"\n\
             allowed_cidrs = [\"192.168.1.11/32\"]\n",
        );
        let uses = secret_uses(&config);
        assert_eq!((uses[0].owner.as_str(), uses[0].name.as_str()), ("/adapters/hue", "hue-key"));
        // The bridge certificate pairing saved is read by the hub like the key beside it.
        assert_eq!(
            (uses[1].setting.as_str(), uses[1].owner.as_str(), uses[1].name.as_str()),
            ("pinned_ca_secret", "/adapters/hue", "hue.hue.bridge_cert_pem")
        );
        assert_eq!(hub_resolved("adapters/other/k", "/adapters/hue"), ("/adapters/other".into(), "k".into()));
        assert_eq!(notify_owner("k"), ("/adapters/notify".into(), "k".into()));
        assert_eq!(notify_owner("mail/k"), ("/adapters/mail".into(), "k".into()));
    }
    /// A Vidaa television's pairing is written when it is paired; its certificates are saved
    /// beforehand like any other secret.
    #[test]
    fn a_vidaa_pairing_is_not_a_secret_to_save_beforehand() {
        let config = config(
            "[tv]\nenabled = true\nallowed_cidrs = [\"192.168.1.94/32\"]\n\
             [[tv.televisions]]\nid = \"den\"\ndialect = \"vidaa\"\nhost = \"192.168.1.94\"\n\
             secure = true\nsecret_handle = \"secret://tv-den-pairing\"\n\
             tls_secret_handle = \"secret://tv-den-tls\"\n\
             [[tv.televisions]]\nid = \"lounge\"\ndialect = \"bravia\"\nhost = \"192.168.1.94\"\n\
             secret_handle = \"secret://tv-lounge-key\"\n",
        );
        let names: Vec<String> = secret_uses(&config).into_iter().map(|used| used.name).collect();
        assert_eq!(names, ["tv-den-tls", "tv-lounge-key"]);
    }
}
