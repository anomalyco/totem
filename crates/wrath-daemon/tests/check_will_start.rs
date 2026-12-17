//! `wrathd check` runs the rules the hub applies when it starts each integration, and says
//! what will not start and why, with exit code 2.
//!
//! Before, `check` printed "Integrations that will start" for integrations the hub then
//! refused: a saved secret with the vault off or missing from the vault, an address outside
//! the home network, or two integrations that describe the same reading differently.

use std::path::{Path, PathBuf};
use std::process::{Command, Output};

struct Home {
    dir: PathBuf,
}

impl Home {
    fn new(tag: &str) -> Self {
        let dir = std::env::temp_dir().join(format!("wrath-check-start-{tag}-{}", uuid::Uuid::now_v7()));
        std::fs::create_dir_all(&dir).expect("temp dir");
        Self { dir }
    }

    fn config(&self, vault: bool, body: &str) -> PathBuf {
        let path = self.dir.join("wrath.toml");
        std::fs::write(
            &path,
            format!(
                "[daemon]\nbus_id = \"check\"\ndata_dir = \"{}\"\n\n[vault]\nenabled = {vault}\n\n{body}",
                self.dir.join("data").display()
            ),
        )
        .expect("write config");
        path
    }

    fn wrathd(&self, config: &Path, args: &[&str], env: &[(&str, &str)]) -> Output {
        let mut command = Command::new(env!("CARGO_BIN_EXE_wrathd"));
        command
            .arg("--config")
            .arg(config)
            .args(args)
            .env("HOME", &self.dir)
            .env_remove("WRATH_CONFIG")
            .current_dir(&self.dir);
        for (key, value) in env {
            command.env(key, value);
        }
        command.output().expect("run wrathd")
    }
}

impl Drop for Home {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

fn text(output: &Output) -> String {
    format!(
        "{}{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    )
}

const HUE: &str = "[hue]\nenabled = true\nbase_url = \"https://192.168.1.11\"\n\
                   application_key = \"secret://hue-key\"\nallowed_cidrs = [\"192.168.1.11/32\"]\n";

const NOTIFY: &str = "[notify]\nenabled = true\ndefault_channel = \"phones\"\nallowed_cidrs = [\"192.168.1.25/32\"]\n\n\
                      [[notify.channels]]\nname = \"phones\"\nkind = \"ntfy\"\nurl = \"http://192.168.1.25\"\n\
                      topic = \"home-alerts\"\nsecret_handle = \"secret://ntfy_token\"\n";

const FRIGATE: &str = "[frigate]\nenabled = true\n\n[[frigate.sources]]\nname = \"garage\"\n\
                      owned_prefix = \"/frigate/garage\"\nhost = \"192.168.1.102\"\nbackend = \"reolink\"\nchannel = 1\n\
                      secret_handle = \"secret://frigate_garage_key\"\nallowed_cidrs = [\"192.168.1.102/32\"]\n";

#[test]
fn a_saved_secret_with_the_vault_off_will_not_start() {
    let home = Home::new("vault-off");
    for body in [HUE, NOTIFY] {
        let config = home.config(false, body);
        let out = home.wrathd(&config, &["check"], &[]);
        let said = text(&out);
        assert_eq!(out.status.code(), Some(2), "{said}");
        assert!(said.contains("the vault is turned off"), "{said}");
        assert!(said.contains("Fix: set enabled = true under [vault]"), "{said}");
    }
}

#[test]
fn an_address_outside_the_home_network_will_not_start() {
    let home = Home::new("cidr");
    let config = home.config(
        false,
        "[mqtt]\nenabled = true\nhost = \"192.168.1.20\"\nallowed_cidrs = [\"8.8.8.8/32\"]\n",
    );
    let out = home.wrathd(&config, &["check"], &[]);
    let said = text(&out);
    assert_eq!(out.status.code(), Some(2), "{said}");
    assert!(said.contains("[mqtt] allowed_cidrs entry '8.8.8.8/32' is not a home network"), "{said}");
}

#[test]
fn a_secret_missing_from_the_vault_names_the_command_that_saves_it() {
    let home = Home::new("missing");
    let config = home.config(true, FRIGATE);
    // Make the vault exist, with the key saved under the integration instead of the device,
    // as the docs used to say (wrathd vault seal-secret now refuses that owner).
    let variable = format!("CHECK_KEY_{}", uuid::Uuid::now_v7().simple());
    std::env::set_var(&variable, "a-device-key");
    wrath_daemon::vault_cli::seal_secret(
        &config,
        "/adapters/frigate",
        "frigate_garage_key",
        "password",
        &["192.168.1.102".to_string()],
        Some(&variable),
    )
    .expect("seal under the integration");
    let out = home.wrathd(&config, &["check"], &[]);
    let said = text(&out);
    assert_eq!(out.status.code(), Some(2), "{said}");
    assert!(said.contains("Integrations that will not start (1)"), "{said}");
    assert!(said.contains("saved for /adapters/frigate, but the hub reads it as /adapters/garage"), "{said}");
    assert!(
        said.contains("wrathd vault seal-secret --adapter /adapters/garage --name frigate_garage_key"),
        "{said}"
    );

    // Saved where the hub reads it, check is satisfied.
    let sealed = home.wrathd(
        &config,
        &[
            "vault", "seal-secret", "--adapter", "/adapters/garage", "--name", "frigate_garage_key",
            "--kind", "password", "--allowed-host", "192.168.1.102", "--value-env", "CHECK_KEY",
        ],
        &[("CHECK_KEY", "a-device-key")],
    );
    assert!(sealed.status.success(), "{}", text(&sealed));
    let out = home.wrathd(&config, &["check"], &[]);
    assert!(out.status.success(), "{}", text(&out));
    assert!(text(&out).contains("Integrations that will start (1)"), "{}", text(&out));
}

#[test]
fn two_integrations_that_describe_one_reading_differently_are_named() {
    use wrath_daemon::config::DaemonConfig;
    use wrath_daemon::start_check::integration_definitions;
    let home = Home::new("clash");
    let body = "[wled]\nenabled = true\n\n[[wled.devices]]\nname = \"shelf-leds\"\ndevice_base_url = \"http://192.168.1.91\"\n\
                owned_prefix = \"/wled/shelf-leds\"\nallowed_cidrs = [\"192.168.1.91/32\"]\n\n\
                [zigbee]\nenabled = true\nhost = \"192.168.1.20\"\nallowed_cidrs = [\"192.168.1.20/32\"]\n";
    let config = home.config(false, body);
    let loaded = DaemonConfig::load(&config).expect("valid");
    let color = |id: &str| {
        integration_definitions(id, &loaded).unwrap_or_else(|| {
            let plugins = wrath_daemon::plugins::Plugins::new(&home.dir, None);
            let plugin = plugins.get(id).expect("known plugin");
            plugin.derived.emitted_schemas().iter()
                .filter_map(|name| wrath_daemon::plugins::schemas::descriptor(name.family())).collect()
        })
            .into_iter()
            .find(|schema| schema.name.to_string() == "color@1")
    };
    let differ = color("wled").is_some() && color("zigbee").is_some() && color("wled") != color("zigbee");
    let out = home.wrathd(&config, &["check"], &[]);
    let said = text(&out);
    if differ {
        assert_eq!(out.status.code(), Some(2), "{said}");
        assert!(said.contains("WLED") && said.contains("Zigbee"), "{said}");
        assert!(said.contains("report color in different ways"), "{said}");
        assert!(said.contains("set enabled = false under [wled] or under [zigbee]"), "{said}");
    } else {
        assert!(out.status.success(), "the two now agree, so both start: {said}");
    }
}

/// The Genie Aladdin Connect section as the guide writes it, at a made-up cloud address.
const GENIE: &str = "[clock]\nenabled = true\n[[clock.schedules]]\nname = \"minute\"\ninterval_ms = 60000\n\
                     [aladdin]\nenabled = true\napi_mode = \"genie_oauth2\"\n\
                     api_base_url = \"https://api.genie.test/v1\"\nallowed_hosts = [\"api.genie.test\"]\n";

#[test]
fn every_aladdin_misconfiguration_names_the_setting_to_fix() {
    let home = Home::new("aladdin-fields");
    for (extra, field) in [
        ("secret_handle = \"secret://vault/aladdin\"\n", "[aladdin] secret_handle "),
        ("api_key_secret_handle = \"secret://adapters/aladdin/key\"\n", "[aladdin] api_key_secret_handle "),
        ("api_mode = \"genie\"\n", "[aladdin] api_mode "),
        ("allowed_hosts = [\"auth.genie.test\"]\n", "[aladdin] allowed_hosts "),
        ("confirm_timeout_secs = 90\n", "[aladdin] confirm_timeout_secs "),
    ] {
        // The later key wins over the guide's own value, so each case changes one setting.
        let body = GENIE
            .lines()
            .filter(|line| {
                let key = extra.split('=').next().unwrap_or_default().trim();
                !line.starts_with(&format!("{key} "))
            })
            .collect::<Vec<_>>()
            .join("\n");
        let config = home.config(true, &format!("{body}\n{extra}"));
        let out = home.wrathd(&config, &["check"], &[]);
        let said = text(&out);
        assert!(!out.status.success(), "{extra:?} must not pass check: {said}");
        assert!(said.contains(field), "{extra:?} should name {field}: {said}");
    }
}

#[test]
fn the_genie_sign_in_is_found_where_seal_oauth_saves_it() {
    let home = Home::new("aladdin-sign-in");
    let config = home.config(true, GENIE);
    // The shipped handle names a sign-in that is not saved yet: check says how to save it.
    let out = home.wrathd(&config, &["check"], &[]);
    let said = text(&out);
    assert_eq!(out.status.code(), Some(2), "{said}");
    assert!(said.contains("secret://aladdin_oauth"), "{said}");
    assert!(
        said.contains("wrathd vault seal-oauth --adapter /adapters/aladdin --name aladdin_oauth"),
        "{said}"
    );

    // Saved exactly as the guide says, check is satisfied.
    let variable = format!("CHECK_REFRESH_{}", uuid::Uuid::now_v7().simple());
    std::env::set_var(&variable, "a-refresh-token");
    wrath_daemon::vault_cli::seal_oauth(
        &config,
        "/adapters/aladdin",
        "aladdin_oauth",
        "https://auth.genie.test/oauth2/token",
        &["api.genie.test".to_string()],
        None,
        None,
        Some(&variable),
    )
    .expect("seal the Genie sign-in");
    let out = home.wrathd(&config, &["check"], &[]);
    assert!(out.status.success(), "{}", text(&out));
}
