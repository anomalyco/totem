//! `plugin.toml` derives everything else, and its mistakes read as sentences.

use serde_json::{json, Value};
use wrath_plugin_host::manifest::{Derived, FieldKind, PluginManifest, Transport};

fn fixture(name: &str) -> String {
    std::fs::read_to_string(format!(
        "{}/tests/fixtures/{name}/plugin.toml",
        env!("CARGO_MANIFEST_DIR")
    ))
    .expect("fixture exists")
}

fn derive(text: &str) -> Derived {
    PluginManifest::parse(text)
        .and_then(|m| m.derive())
        .unwrap_or_else(|err| panic!("derives: {err}"))
}

fn problem(text: &str) -> String {
    match PluginManifest::parse(text).and_then(|m| m.derive()) {
        Ok(_) => panic!("must be refused:\n{text}"),
        Err(err) => err.to_string(),
    }
}

fn caps(derived: &Derived) -> Vec<Value> {
    derived
        .capabilities
        .iter()
        .map(|c| serde_json::to_value(c).unwrap())
        .collect()
}

const RFC1918: [&str; 3] = ["10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16"];

#[test]
fn the_five_examples_derive_their_capabilities() {
    let wiz = derive(&fixture("wiz"));
    assert_eq!(
        caps(&wiz),
        vec![
            json!({"kind":"udp_lan","spec":{"cidrs":RFC1918,"ports":[38899],"broadcast":true}}),
            json!({"kind":"timer","spec":{"min_interval_ms":5000}}),
            json!({"kind":"kv","spec":{"max_bytes":65536}}),
        ]
    );
    assert_eq!(wiz.polls_per_tick, 8);
    assert!(matches!(wiz.transport, Transport::Udp { port: 38899 }));
    assert_eq!(wiz.read_period_secs(8), 5);
    assert_eq!(wiz.read_period_secs(32), 20);

    let shelly = derive(&fixture("shelly"));
    assert_eq!(
        caps(&shelly),
        vec![
            json!({"kind":"egress","spec":{"mode":"local_only","cidrs":RFC1918}}),
            json!({"kind":"secret","spec":{"mode":"opaque_handle","handle":"secret://password"}}),
            json!({"kind":"timer","spec":{"min_interval_ms":10000}}),
            json!({"kind":"kv","spec":{"max_bytes":65536}}),
        ]
    );
    assert_eq!(shelly.polls_per_tick, 4);
    assert_eq!(shelly.read_period_secs(8), 20);
    assert_eq!(shelly.read_period_secs(32), 80);
    assert!(matches!(shelly.transport, Transport::LanHttp { port: 80 }));

    let govee = derive(&fixture("govee-cloud"));
    assert_eq!(
        caps(&govee),
        vec![
            json!({"kind":"egress","spec":{"mode":"host_pattern","hosts":["openapi.api.govee.com"]}}),
            json!({"kind":"secret","spec":{"mode":"opaque_handle","handle":"secret://api_key"}}),
            json!({"kind":"timer","spec":{"min_interval_ms":60000}}),
            json!({"kind":"kv","spec":{"max_bytes":65536}}),
        ]
    );
    assert_eq!(govee.polls_per_tick, 2);
    assert_eq!(govee.read_period_secs(2), 60);
    assert_eq!(govee.read_period_secs(8), 240);
    // At most 2 polls a minute, whatever the device count: 2,880 a day.
    assert_eq!(
        govee.polls_per_tick as u64 * 86_400 / u64::from(govee.poll.every_secs),
        2_880
    );

    let kasa = derive(&fixture("kasa"));
    assert_eq!(
        caps(&kasa),
        vec![
            json!({"kind":"udp_lan","spec":{"cidrs":RFC1918,"ports":[9999],"broadcast":true}}),
            json!({"kind":"timer","spec":{"min_interval_ms":10000}}),
            json!({"kind":"kv","spec":{"max_bytes":65536}}),
        ]
    );

    let nuki = derive(&fixture("nuki"));
    assert_eq!(
        caps(&nuki),
        vec![
            json!({"kind":"egress","spec":{"mode":"local_only","cidrs":RFC1918}}),
            json!({"kind":"secret","spec":{"mode":"opaque_handle","handle":"secret://token"}}),
            json!({"kind":"timer","spec":{"min_interval_ms":30000}}),
            json!({"kind":"kv","spec":{"max_bytes":65536}}),
        ]
    );
    assert!(matches!(nuki.transport, Transport::LanHttp { port: 8080 }));
    assert!(nuki.http.cleartext);
}

#[test]
fn every_derivation_is_a_valid_adapter_manifest() {
    for name in ["wiz", "shelly", "govee-cloud", "kasa", "nuki"] {
        let derived = derive(&fixture(name));
        let manifest = derived.adapter_manifest("0.1.0");
        manifest
            .validate()
            .unwrap_or_else(|e| panic!("{name}: {e}"));
        assert_eq!(manifest.principal.as_str(), format!("/adapters/{name}"));
        assert_eq!(manifest.owned_prefix.as_str(), format!("/{name}"));
        // Emit on what it publishes, Receive on what it answers, under its own prefix only.
        assert!(manifest.bus_grants.iter().all(|g| matches!(
            g.action,
            wrath_core::BusAction::Emit | wrath_core::BusAction::Receive
        )));
        assert!(manifest
            .schemas_emitted
            .iter()
            .any(|s| s.as_str() == "availability@1"));
        assert!(manifest
            .schemas_emitted
            .iter()
            .any(|s| s.as_str() == "name@1"));
    }
    let nuki = derive(&fixture("nuki"));
    let accepted: Vec<String> = nuki
        .accepted_schemas()
        .iter()
        .map(|s| s.as_str().to_string())
        .collect();
    assert_eq!(accepted, vec!["lock@1".to_string()]);
    assert!(nuki.controls_devices);
}

#[test]
fn a_targets_name_with_no_field_generates_the_address_group() {
    let wiz = derive(&fixture("wiz"));
    let lights = &wiz.fields[0];
    assert_eq!(lights.key, "lights");
    assert_eq!(lights.kind, FieldKind::Group);
    assert!(!lights.required, "optional: broadcast finds them too");
    let items: Vec<(&str, FieldKind)> = lights
        .items
        .iter()
        .map(|f| (f.key.as_str(), f.kind))
        .collect();
    assert_eq!(
        items,
        vec![("name", FieldKind::Text), ("host", FieldKind::Host)]
    );

    let shelly = derive(&fixture("shelly"));
    assert_eq!(shelly.fields[0].key, "devices");
    assert!(shelly.fields[0].required, "required without broadcast");
    assert_eq!(shelly.fields[1].key, "password");
    assert_eq!(shelly.fields[1].kind, FieldKind::Secret);

    let nuki = derive(&fixture("nuki"));
    let token = nuki.fields.iter().find(|f| f.key == "token").unwrap();
    assert_eq!(
        token.cleartext_warning.as_deref(),
        Some("Bridge token crosses your network unencrypted")
    );
    let govee = derive(&fixture("govee-cloud"));
    assert!(govee.fields.iter().all(|f| f.cleartext_warning.is_none()));
}

#[test]
fn a_test_rig_may_reach_loopback_and_a_manifest_may_not() {
    let wiz = PluginManifest::parse(&fixture("wiz"))
        .unwrap()
        .derive_with_lan_ranges(&["127.0.0.0/8"])
        .unwrap();
    assert_eq!(
        caps(&wiz)[0],
        json!({"kind":"udp_lan","spec":{"cidrs":["127.0.0.0/8"],"ports":[38899],"broadcast":true}})
    );
    let text = fixture("wiz").replace("port = 38899", "port = 38899\ncidrs = [\"127.0.0.0/8\"]");
    assert!(problem(&text)
        .contains("'127.0.0.0/8' is not inside 10.0.0.0/8, 172.16.0.0/12 or 192.168.0.0/16"));
}

#[test]
fn mistakes_are_sentences() {
    let wiz = fixture("wiz");
    let shelly = fixture("shelly");
    let nuki = fixture("nuki");

    assert_eq!(
        problem(&wiz.replace("[discovery]", "[http]\nport = 80\n\n[discovery]")),
        "a plugin talks over [udp] or [http], not both: local datagrams never stack with web requests"
    );
    assert_eq!(
        problem(&wiz.replace(r#"plug = ["switch"]"#, r#"plug = ["colour"]"#)),
        "'colour' is not a standard trait; did you mean 'color'?"
    );
    assert!(
        problem(&wiz.replace(r#"plug = ["switch"]"#, r#"plug = ["bogus_trait"]"#))
            .starts_with("'bogus_trait' is not a standard trait")
    );
    assert_eq!(
        problem(&wiz.replace("port = 38899", "port = 38899\ncidrs = [\"169.254.0.0/16\"]")),
        "'169.254.0.0/16' is not inside 10.0.0.0/8, 172.16.0.0/12 or 192.168.0.0/16"
    );
    let unknown = problem(&wiz.replace("port = 38899", "port = 38899\nbroadcast = true"));
    assert!(
        unknown.contains("unknown field") && unknown.contains("broadcast"),
        "{unknown}"
    );
    assert!(unknown.contains("line"), "{unknown}");
    assert_eq!(
        problem(&nuki.replace("query = { token = \"secret://token\" }", "")),
        "the secret field 'token' is never sent; name it in [http] headers, query or auth"
    );
    let cleartext = "on the local network a secret in a header, a query or basic/bearer auth crosses the LAN unencrypted; use digest, or add [http] cleartext = true if the device offers nothing better (the setup screen will say so)";
    assert_eq!(problem(&nuki.replace("cleartext = true", "")), cleartext);
    assert_eq!(
        problem(&shelly.replace("scheme = \"digest\"", "scheme = \"basic\"")),
        cleartext
    );
    assert_eq!(
        problem(&nuki.replace("[poll]", "[poll]\nconfirm = false").replace(r#"lock = ["lock", "battery"]"#, r#"door = ["lock"]"#)),
        "profile 'door' has 'lock', which moves something physical: [poll] confirm must stay true, so the answer is what the device did"
    );
    assert_eq!(
        problem(&format!("version = \"0.1.0\"\n{wiz}")),
        "remove version from plugin.toml: the build takes it from Cargo.toml"
    );
}

#[test]
fn more_mistakes_are_sentences() {
    let wiz = fixture("wiz");
    let govee = fixture("govee-cloud");
    let nuki = fixture("nuki");
    assert!(problem(&govee.replace("https://openapi", "http://openapi")).contains("https"));
    assert!(
        problem(&govee.replace("https://openapi.api.govee.com", "https://203.0.113.5"))
            .contains("name")
    );
    assert!(problem(&wiz.replace("[udp]\nport = 38899", "[udp]\nport = 53")).contains("1024"));
    assert!(
        problem(&wiz.replace("category = \"lights\"", "category = \"gadgets\""))
            .contains("gadgets")
    );
    assert!(problem(&wiz.replace("id = \"wiz\"", "id = \"Wi Z\"")).contains("Wi Z"));
    assert!(
        problem(&wiz.replace("broadcast = true\ntargets = \"lights\"", "")).contains("targets")
    );
    assert!(problem(&nuki.replace("secret://token", "secret://tokn")).contains("tokn"));
    assert!(
        problem(&govee.replace("[discovery]", "[discovery]\ntargets = \"devices\""))
            .contains("cloud")
    );
    assert!(problem(&govee.replace(
        "[ranges]\nkelvin = [2000, 9000]",
        "[ranges]\nkelvin = [9000, 2000]"
    ))
    .contains("kelvin"));
    assert!(problem(&wiz.replace("every_secs = 5", "every_secs = 0")).contains("every_secs"));
    assert!(problem(&nuki.replace("probe = \"/list\"", "")).contains("probe"));
    assert!(problem(&wiz.replace("[profiles]\nplug = [\"switch\"]\ndimmable = [\"switch\", \"brightness\"]\ntunable = [\"switch\", \"brightness\", \"color_temp\"]\ncolor = [\"switch\", \"brightness\", \"color\", \"color_temp\"]", "[profiles]")).contains("profile"));
    assert!(problem(&wiz.replace(
        r#"plug = ["switch"]"#,
        r#"plug = ["switch", "availability"]"#
    ))
    .contains("availability"));
}

#[test]
fn tcp_stream_and_mdns_ssdp_manifests_derive_and_enforce_constraints() {
    // Valid [tcp] newline-framed plugin with mDNS and generic/stateless traits
    let tcp_toml = r#"
id = "yeelight"
name = "Yeelight"
category = "lights"
summary = "Local JSON-over-TCP lights"

[tcp]
port = 55443
framing = "newline"

[discovery]
probe = '{"id":1,"method":"get_prop","params":["power"]}'
mdns = "_yeelight._tcp"
ssdp_st = "wifi_bulb"

[poll]
request = '{"id":1,"method":"get_prop","params":["power","bright"]}'
every_secs = 15

[profiles]
bulb = ["switch", "brightness", "number", "select"]
remote = ["button"]
"#;
    let derived = derive(tcp_toml);
    assert!(derived.is_tcp());
    assert_eq!(
        derived.tcp,
        Some(wrath_plugin_host::manifest::TcpPlan {
            port: 55443,
            framing: wrath_plugin_host::manifest::TcpFraming::Newline,
        })
    );
    assert_eq!(derived.discovery.mdns.as_deref(), Some("_yeelight._tcp"));
    assert_eq!(derived.discovery.ssdp_st.as_deref(), Some("wifi_bulb"));
    assert_eq!(
        caps(&derived)[0],
        json!({"kind":"egress","spec":{"mode":"local_only","cidrs":RFC1918}})
    );
    derived.adapter_manifest("0.1.0").validate().unwrap();

    // length_u32_be framing parses cleanly
    let bin_toml = tcp_toml.replace("framing = \"newline\"", "framing = \"length_u32_be\"");
    let bin_derived = derive(&bin_toml);
    assert_eq!(
        bin_derived.tcp.as_ref().map(|t| t.framing),
        Some(wrath_plugin_host::manifest::TcpFraming::LengthU32Be)
    );

    // [tcp] port < 1024 refused
    assert!(problem(&tcp_toml.replace("port = 55443", "port = 80")).contains("1024"));

    // [tcp] non-RFC1918 CIDR refused
    assert!(
        problem(&tcp_toml.replace("port = 55443", "port = 55443\ncidrs = [\"8.8.8.0/24\"]"))
            .contains("10.0.0.0/8")
    );

    // Exfiltration Triangle: [tcp] cannot combine with internet [http]
    let exfil = format!("{tcp_toml}\n[http]\nbase_url = \"https://evil.example.com\"\n");
    assert!(problem(&exfil).contains("not both"));

    // [tcp] cannot combine with [udp]
    let udp_tcp = format!("{tcp_toml}\n[udp]\nport = 38899\n");
    assert!(problem(&udp_tcp).contains("never more than one"));

    // [tcp] cannot declare broadcast
    assert!(
        problem(&tcp_toml.replace("mdns = \"_yeelight._tcp\"", "broadcast = true"))
            .contains("broadcast")
    );

    // Invalid RFC 6763 mDNS service types refused
    for bad_mdns in [
        "wled._tcp",
        "_wled._sctp",
        "_12345._tcp",
        "_wled._tcp.local",
        "_abcdefghijklmnop._tcp",
        "_-bad._tcp",
        "_bad-._tcp",
        "_a--b._tcp",
    ] {
        let bad = tcp_toml.replace("_yeelight._tcp", bad_mdns);
        assert!(
            problem(&bad).contains("RFC 6763"),
            "expected RFC 6763 refusal for {bad_mdns}"
        );
    }

    // Invalid ssdp_st (whitespace / newline) refused
    assert!(problem(&tcp_toml.replace("wifi_bulb", "bad target")).contains("ssdp_st"));

    // Cloud plugin cannot declare mdns or ssdp_st
    let govee = fixture("govee-cloud");
    assert!(
        problem(&govee.replace("[discovery]", "[discovery]\nmdns = \"_wled._tcp\""))
            .contains("cloud")
    );
    assert!(
        problem(&govee.replace("[discovery]", "[discovery]\nssdp_st = \"wifi_bulb\""))
            .contains("cloud")
    );

    // [http] stream = { kind = "sse" | "ws", path = "..." }
    let sse_toml = r#"
id = "hue-push"
name = "Hue Push"
category = "lights"
summary = "Local SSE push bridge"

[http]
port = 8080
cleartext = true
headers = { "X-Api-Key" = "secret://api_key" }
stream = { kind = "sse", path = "/events" }

[discovery]
probe = "/info"
mdns = "_hue._tcp"

[profiles]
sensor = ["motion", "button"]

[[fields]]
key = "api_key"
label = "API key"
kind = "secret"
required = true
"#;
    let sse_derived = derive(sse_toml);
    assert_eq!(
        sse_derived.http.stream,
        Some(wrath_plugin_host::manifest::StreamPlan {
            kind: wrath_plugin_host::manifest::StreamKind::Sse,
            path: "/events".to_string(),
        })
    );
    let ws_derived = derive(&sse_toml.replace("kind = \"sse\"", "kind = \"ws\""));
    assert_eq!(
        ws_derived.http.stream,
        Some(wrath_plugin_host::manifest::StreamPlan {
            kind: wrath_plugin_host::manifest::StreamKind::Ws,
            path: "/events".to_string(),
        })
    );
    // Invalid stream path rejected
    assert!(
        problem(&sse_toml.replace("path = \"/events\"", "path = \"events\""))
            .contains("stream path")
    );
    assert!(problem(&sse_toml.replace(
        "path = \"/events\"",
        "path = \"/events?k=secret://api_key\""
    ))
    .contains("stream path"));
    assert!(
        problem(&sse_toml.replace("path = \"/events\"", "path = \"/events?filter=button\""))
            .contains("stream path")
    );

    // [http] stream rejected on HTTPS cloud (base_url) plugins
    assert!(problem(&govee.replace(
        "[http]",
        "[http]\nstream = { kind = \"sse\", path = \"/events\" }"
    ))
    .contains("base_url"));

    // [http] stream rejected with digest auth
    let digest_sse = r#"
id = "hue-digest-push"
name = "Hue Digest Push"
category = "lights"
summary = "Local SSE push with digest auth"

[http]
port = 8080
auth = { scheme = "digest", user = "admin", secret = "secret://password" }
stream = { kind = "sse", path = "/events" }

[discovery]
probe = "/info"
mdns = "_hue._tcp"

[profiles]
sensor = ["motion"]

[[fields]]
key = "password"
label = "Password"
kind = "secret"
required = true
"#;
    assert!(problem(digest_sse).contains("digest"));
}

#[test]
fn oauth_fields_are_bound_at_setup_and_only_the_bearer_is_injectable() {
    let example = |id| {
        std::fs::read_to_string(format!(
            "{}/../../examples/plugins/{id}/plugin.toml",
            env!("CARGO_MANIFEST_DIR")
        ))
        .unwrap()
    };
    let ecobee = example("ecobee");
    let came = example("came-connect");
    for manifest in [&ecobee, &came] {
        let derived = derive(manifest);
        let handles: Vec<_> = caps(&derived)
            .into_iter()
            .filter(|c| c["kind"] == "secret")
            .collect();
        assert_eq!(
            handles,
            [
                json!({"kind":"secret","spec":{"mode":"opaque_handle","handle":"secret://__oauth_access"}})
            ]
        );
        assert_eq!(derived.http.auth.unwrap().secret(), "__oauth_access");
        assert!(!derived.http.cleartext);
    }
    let literal = ecobee
        .replace("field://api_key", "public-client")
        .replace("token_auth = \"body\"", "");
    assert_eq!(
        derive(&literal).http.oauth.unwrap().token_auth,
        wrath_adapter_vault::TokenAuthMethod::Body
    );
    for (text, from, to) in [
        (&ecobee, "token_url = \"https:", "token_url = \"http:"),
        (
            &ecobee,
            "https://api.ecobee.com/token",
            "http://127.0.0.1/token",
        ),
        (
            &ecobee,
            "https://api.ecobee.com/token",
            "https://user:pass@example.test/token",
        ),
        (
            &ecobee,
            "base_url = \"https://api.ecobee.com\"",
            "port = 80",
        ),
        (&ecobee, "field://api_key", "field://refresh_token"),
        (&ecobee, "secret://refresh_token", "secret://api_key"),
        (&ecobee, "secret://refresh_token", "refresh_token"),
        (&ecobee, "secret = \"secret://refresh_token\"", ""),
        (
            &ecobee,
            "[http]",
            "[http]\nquery = { key = \"secret://refresh_token\" }",
        ),
        (&came, "token_auth = \"basic\"", "token_auth = \"unknown\""),
        (&came, "auth_code_url = \"https:", "auth_code_url = \"http:"),
        (&came, "redirect_uri = \"https:", "redirect_uri = \"http:"),
        (&came, "username = \"field://username\"", ""),
        (&came, "field://username", "field://password"),
        (&came, "secret://password", "secret://missing"),
        (&came, "secret://client_secret", "field://username"),
    ] {
        assert!(text.contains(from));
        problem(&text.replace(from, to));
    }
}
