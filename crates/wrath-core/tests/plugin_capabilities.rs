//! A plugin reaches only what it declares: datagrams to declared local ranges and ports, a
//! bounded timer and a bounded private store (decision 0015).

use serde_json::json;
use wrath_core::{
    intersect_sandbox_capabilities, is_private_ipv4_cidr, validate_sandbox_capabilities,
    EgressRule, ManifestError, SandboxCapability, SecretMode, MAX_KV_BYTES, MIN_TIMER_INTERVAL_MS,
};

fn udp(cidrs: &[&str], ports: &[u16], broadcast: bool) -> SandboxCapability {
    SandboxCapability::UdpLan {
        cidrs: cidrs.iter().map(|c| (*c).to_string()).collect(),
        ports: ports.to_vec(),
        broadcast,
    }
}

fn invalid(caps: &[SandboxCapability]) -> String {
    match validate_sandbox_capabilities(caps) {
        Err(err) => err.to_string(),
        Ok(()) => panic!("{caps:?} must be refused"),
    }
}

#[test]
fn the_wire_shape_is_kind_and_spec() {
    let cap = udp(&["192.168.0.0/16"], &[38899], true);
    assert_eq!(
        serde_json::to_value(&cap).unwrap(),
        json!({"kind": "udp_lan", "spec": {"cidrs": ["192.168.0.0/16"], "ports": [38899], "broadcast": true}})
    );
    assert_eq!(
        serde_json::to_value(SandboxCapability::Timer {
            min_interval_ms: 5000
        })
        .unwrap(),
        json!({"kind": "timer", "spec": {"min_interval_ms": 5000}})
    );
    assert_eq!(
        serde_json::to_value(SandboxCapability::Kv { max_bytes: 65536 }).unwrap(),
        json!({"kind": "kv", "spec": {"max_bytes": 65536}})
    );
    let back: SandboxCapability = serde_json::from_value(
        json!({"kind": "udp_lan", "spec": {"cidrs": ["10.0.0.0/8"], "ports": [9999], "broadcast": false}}),
    )
    .unwrap();
    assert_eq!(back, udp(&["10.0.0.0/8"], &[9999], false));
}

#[test]
fn private_ipv4_ranges_are_rfc1918_or_loopback_only() {
    for ok in [
        "10.0.0.0/8",
        "172.16.0.0/12",
        "192.168.0.0/16",
        "192.168.1.20/32",
        "127.0.0.0/8",
        "10.1.0.0/16",
    ] {
        assert!(is_private_ipv4_cidr(ok), "{ok}");
    }
    for bad in [
        "169.254.0.0/16",
        "169.254.169.254/32",
        "0.0.0.0/0",
        "10.0.0.0/7",
        "172.0.0.0/8",
        "8.8.8.0/24",
        "fc00::/7",
        "::1/128",
        "192.168.1.1/24",
        "192.168.0.0",
        "192.168.0.0/33",
        "not a range",
    ] {
        assert!(!is_private_ipv4_cidr(bad), "{bad}");
    }
}

#[test]
fn a_udp_lan_capability_is_strict() {
    validate_sandbox_capabilities(&[udp(&["192.168.0.0/16", "10.0.0.0/8"], &[38899, 9999], true)])
        .expect("a valid declaration");

    assert!(invalid(&[udp(&[], &[38899], false)]).contains("at least one"));
    assert!(invalid(&[udp(&["169.254.0.0/16"], &[38899], false)]).contains("169.254.0.0/16"));
    assert!(invalid(&[udp(&["0.0.0.0/0"], &[38899], false)]).contains("0.0.0.0/0"));
    assert!(invalid(&[udp(&["192.168.0.0/16"], &[], false)]).contains("port"));
    assert!(invalid(&[udp(&["192.168.0.0/16"], &[53], false)]).contains("53"));
    assert!(invalid(&[udp(&["192.168.0.0/16"], &[1023], false)]).contains("1024"));
    assert!(invalid(&[udp(&["192.168.0.0/16"], &[9999, 9999], false)]).contains("twice"));
}

#[test]
fn a_timer_and_a_store_are_bounded() {
    validate_sandbox_capabilities(&[
        SandboxCapability::Timer {
            min_interval_ms: MIN_TIMER_INTERVAL_MS,
        },
        SandboxCapability::Kv {
            max_bytes: MAX_KV_BYTES,
        },
    ])
    .expect("the bounds themselves are allowed");
    assert_eq!(MIN_TIMER_INTERVAL_MS, 1000);
    assert_eq!(MAX_KV_BYTES, 16 * 1024 * 1024);

    assert!(invalid(&[SandboxCapability::Timer {
        min_interval_ms: 999
    }])
    .contains("1000"));
    assert!(invalid(&[SandboxCapability::Kv { max_bytes: 0 }]).contains("store"));
    assert!(invalid(&[SandboxCapability::Kv {
        max_bytes: MAX_KV_BYTES + 1
    }])
    .contains("store"));
    assert!(invalid(&[
        SandboxCapability::Timer {
            min_interval_ms: 5000
        },
        SandboxCapability::Timer {
            min_interval_ms: 6000
        },
    ])
    .contains("one timer"));
    assert!(invalid(&[
        SandboxCapability::Kv { max_bytes: 10 },
        SandboxCapability::Kv { max_bytes: 20 },
    ])
    .contains("one store"));
}

#[test]
fn local_datagrams_never_stack_with_internet_egress() {
    let err = validate_sandbox_capabilities(&[
        udp(&["192.168.0.0/16"], &[38899], true),
        SandboxCapability::Egress(EgressRule::HostPattern {
            hosts: vec!["api.example.com".to_string()],
        }),
    ])
    .unwrap_err();
    assert!(
        matches!(err, ManifestError::LocalNetworkAndInternetEgress { .. }),
        "{err:?}"
    );

    // Local HTTP next to local datagrams is not the triangle.
    validate_sandbox_capabilities(&[
        udp(&["192.168.0.0/16"], &[38899], true),
        SandboxCapability::Egress(EgressRule::LocalOnly {
            cidrs: vec!["192.168.0.0/16".to_string()],
        }),
        SandboxCapability::Secret(SecretMode::OpaqueHandle {
            handle: "secret://token".to_string(),
        }),
    ])
    .expect("local only");
}

#[test]
fn host_delegation_cannot_expand_the_parent_allowlist() {
    use wrath_core::grant::host_matches_pattern;

    let rule = |name: &str| EgressRule::HostPattern { hosts: vec![name.to_owned()] };
    for (parent, host, allowed) in [
        ("*", "evil.example", false),
        ("*", "*", false),
        ("*.*.example.com", "api.example.com", false),
        ("*.example.com", "example.com", false),
        ("*.example.com", "evil-example.com", false),
        ("*.example.com", ".example.com", false),
        ("*.Example.Com.", "api.example.com", true),
        ("*.example.com", "a.b.EXAMPLE.com.", true),
        ("example.com", "api.example.com", false),
        ("example.com", "EXAMPLE.COM.", true),
        ("2001:db8::1", "2001:db8::1", true),
    ] {
        assert_eq!(host_matches_pattern(parent, host), allowed, "{parent}: {host}");
        assert_eq!(rule(host).intersect(&rule(parent)), allowed.then(|| rule(host)), "{parent}: {host}");
    }

    let parent = rule("*.example.com");
    for name in ["*.example.com", "*.a.example.com"] {
        let child = rule(name);
        assert_eq!(child.intersect(&parent), Some(child));
        assert!(!host_matches_pattern("*.example.com", name));
    }
    assert_eq!(parent.intersect(&rule("example.com")), None);
    assert_eq!(parent.intersect(&rule("*.a.example.com")), None);
    assert_eq!(rule("*.*.example.com").intersect(&parent), None);
}

#[test]
fn a_child_gets_no_more_than_its_parent() {
    let parent = vec![
        udp(&["192.168.0.0/16"], &[38899, 9999], false),
        SandboxCapability::Timer {
            min_interval_ms: 5000,
        },
        SandboxCapability::Kv { max_bytes: 4096 },
    ];
    let child = vec![
        udp(&["192.168.1.0/24", "10.0.0.0/8"], &[38899, 5555], true),
        SandboxCapability::Timer {
            min_interval_ms: 1000,
        },
        SandboxCapability::Kv { max_bytes: 65536 },
    ];
    let effective = intersect_sandbox_capabilities(&parent, &child).unwrap();
    assert_eq!(
        effective,
        vec![
            udp(&["192.168.1.0/24"], &[38899], false),
            SandboxCapability::Timer {
                min_interval_ms: 5000
            },
            SandboxCapability::Kv { max_bytes: 4096 },
        ]
    );

    // Nothing in common: nothing granted.
    let none = intersect_sandbox_capabilities(
        &[udp(&["10.0.0.0/8"], &[9999], true)],
        &[
            udp(&["192.168.0.0/16"], &[9999], true),
            SandboxCapability::Timer {
                min_interval_ms: 1000,
            },
            SandboxCapability::Kv { max_bytes: 1 },
        ],
    )
    .unwrap();
    assert!(none.is_empty(), "{none:?}");
}
