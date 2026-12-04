//! `ShellyConfig`'s fields are public, so a valid configuration can be mutated after
//! construction. `into_host_bindings` validates again, so a mutation cannot get a plaintext
//! credential or a plaintext origin under an internet-permitting rule mounted.

use totem_adapter_sdk::totem_core::EgressRule;
use totem_adapter_shelly::{ShellyConfig, ShellyFamily};

fn local() -> EgressRule {
    EgressRule::LocalOnly {
        cidrs: vec!["192.168.1.0/24".to_string()],
    }
}

#[test]
fn a_credential_moved_onto_a_plaintext_origin_is_refused() {
    let mut config = ShellyConfig::new(ShellyFamily::Switch, "https://192.168.1.50", local())
        .unwrap()
        .with_authorization_secret("secret://shelly_device_auth")
        .unwrap();
    config.device_base_url = "http://192.168.1.50".to_string();
    assert!(config.into_host_bindings().is_err());
}

#[test]
fn a_secret_added_to_a_plaintext_origin_is_refused() {
    let mut config =
        ShellyConfig::new(ShellyFamily::Switch, "http://192.168.1.50", local()).unwrap();
    config.secret_handle = Some("secret://shelly_device_auth".to_string());
    assert!(config.into_host_bindings().is_err());
}

#[test]
fn a_plaintext_origin_moved_under_an_internet_rule_is_refused() {
    let mut config =
        ShellyConfig::new(ShellyFamily::Switch, "http://192.168.1.50", local()).unwrap();
    config.egress_rule = EgressRule::HostPattern {
        hosts: vec!["192.168.1.50".to_string()],
    };
    assert!(config.into_host_bindings().is_err());
}

#[test]
fn the_unmutated_configurations_are_accepted() {
    let plain = ShellyConfig::new(ShellyFamily::Switch, "http://192.168.1.50", local()).unwrap();
    assert!(plain.into_host_bindings().is_ok());
    let secured = ShellyConfig::new(ShellyFamily::Switch, "https://192.168.1.50", local())
        .unwrap()
        .with_authorization_secret("secret://shelly_device_auth")
        .unwrap();
    assert!(secured.into_host_bindings().is_ok());
}
