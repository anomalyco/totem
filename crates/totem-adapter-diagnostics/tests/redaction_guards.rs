//! Integration guards for the diagnostics redactor and the support-bundle exporter.
//!
//! Everything here goes through the crate's public API only: [`redact_text`], [`redact_value`],
//! [`is_sensitive_key`], [`contains_secret_like`], [`build_bundle`] and
//! [`DiagnosticsBundle::to_json`] / [`DiagnosticsBundle::to_json_with_limit`].
//!
//! What this file proves:
//!
//! 1. `redact_text` removes every class of secret it documents: HTTP `Bearer` / `Basic`
//!    credentials, JWTs, well-known API key prefixes, PEM private key blocks (terminated and
//!    unterminated), URL userinfo, sensitive `key=value` pairs, IPv4 and IPv6 addresses and
//!    high-entropy token blobs.
//! 2. `redact_text` leaves benign text byte-for-byte alone: prose, ISO-8601 timestamps, wall-clock
//!    times, short identifiers, schema names, Totem paths and lowercase hex digests.
//! 3. `redact_value` replaces sensitive keys wholesale, keeps everything else, is depth-bounded
//!    and is deterministic.
//! 4. `is_sensitive_key` agrees with `redact_value` for every spelling in both tables.
//! 5. `contains_secret_like` fires on every planted secret before redaction, is quiet after it,
//!    and is quiet on the benign corpus.
//! 6. The exporter fails closed: a bundle built from metadata carrying a PEM block, a bearer token
//!    and an API key serialises to JSON containing none of them, the detector is strict on a
//!    hand-built document, and a bundle built from scrubbed inputs serialises cleanly.
//! 7. A bundle carries only allowlisted metadata: exactly the expected keys, no event payload, no
//!    file content and no host file path.
//! 8. `to_json_with_limit` refuses a bundle over the cap with `BundleTooLarge`, accepts one
//!    exactly at the cap, and never yields a partial document.
//! 9. Two bundles built from identical inputs serialise byte-identically, and both redactors are
//!    idempotent.
//! 10. Hostile input never panics and always ends clean.
//! 11. `redact_text` always reaches a fixed point: runs of adjacent fixed-length credentials (17,
//!     20, 32 and 64 concatenated access key ids) end fully redacted, and the detector is quiet on
//!     everything the redactor produced.
//! 12. Path fields are scrubbed segment by segment: a blob inside one segment is replaced while the
//!     rest of the path survives, a long mixed-case path is never replaced whole, and an over-long
//!     path field stays bounded.
//! 13. The bundle's own metadata (field names, pattern descriptions) never trips the detector, and
//!     hostile metadata never leaves the exporter unredacted: `to_json` either emits a document
//!     the detector is quiet on or refuses with `RedactionFailed`.
//! 14. The eviction counter is exported in `system.health@1` and defaults to `0`, so a payload
//!     produced before it existed still deserialises.
//!
//! RULES.md rule 4 ("everything is observable, except what must not be kept") and rule 12
//! ("public by default") are what these guards defend.
//!
//! Every planted secret is a synthetic or documentation value: no real credential, no personal
//! data, no local machine path. Addresses use the documentation ranges `192.0.2.0/24`,
//! `198.51.100.0/24` and `2001:db8::/32`.
//!
//! No test here creates a scratch directory: the exporter is never told about one, so asserting
//! that it stayed empty or that its path never appeared in a bundle could not fail. The
//! "no payload, no file content, no host path" property is asserted on what the bundle actually
//! contains instead (see `a_bundle_carries_only_allowlisted_metadata`).

use std::collections::BTreeSet;

use chrono::{DateTime, Utc};
use serde_json::{json, Map, Value};
use totem_adapter_diagnostics::redact::{redaction_patterns, MAX_STRING_BYTES};
use totem_adapter_diagnostics::{
    build_bundle, contains_secret_like, is_sensitive_key, redact_text, redact_value, BusTelemetry,
    DiagnosticsBundle, DiagnosticsError, HealthState, LivenessPolicy, LivenessTracker,
    SubjectHealth, SystemHealth, TelemetryCollector, TelemetryKind, BUNDLE_VERSION,
    MAX_BUNDLE_BYTES, REDACTED,
};

// ---------------------------------------------------------------------------------------------
// Fixtures
// ---------------------------------------------------------------------------------------------

/// Parses a fixed RFC 3339 timestamp, so no test depends on the wall clock.
fn at(text: &str) -> DateTime<Utc> {
    DateTime::parse_from_rfc3339(text)
        .expect("static timestamp parses")
        .with_timezone(&Utc)
}

/// The production liveness policy.
fn policy() -> LivenessPolicy {
    LivenessPolicy::default()
}

/// A fixed aggregate system-health snapshot.
fn system() -> SystemHealth {
    SystemHealth {
        state: HealthState::Online,
        tracked_subjects: 1,
        online: 1,
        stale: 0,
        offline: 0,
        evicted_subjects: 0,
        observed_events: 12,
        uptime_ms: 3_600_000,
        evaluated_at: at("2026-01-01T00:00:00Z"),
    }
}

/// A fixed bus-telemetry snapshot.
fn bus() -> BusTelemetry {
    BusTelemetry {
        observed_events: 12,
        observed_facts: 9,
        observed_requests: 2,
        observed_responses: 1,
        distinct_paths: 2,
        distinct_schemas: 2,
        first_seen: Some(at("2026-01-01T00:00:00Z")),
        last_seen: Some(at("2026-01-01T00:01:00Z")),
    }
}

/// One neutral subject row for `path`.
fn subject(path: &str) -> SubjectHealth {
    SubjectHealth {
        subject_path: path.to_string(),
        subject_thing_id: format!("thing-id-{path}"),
        state: HealthState::Online,
        last_seen: at("2026-01-01T00:00:30Z"),
        missed_intervals: 0,
        observed_events: 3,
        last_schema: Some("sensor.reading@1".to_string()),
    }
}

/// Builds a bundle from the neutral fixtures plus `subjects`.
fn bundle_with(subjects: &[SubjectHealth]) -> DiagnosticsBundle {
    build_bundle(
        at("2026-01-01T00:02:00Z"),
        "totem-adapter-diagnostics",
        "0.1.0",
        &policy(),
        &system(),
        &bus(),
        subjects,
    )
}

/// Builds a single-entry JSON object under a runtime key.
fn object_with(key: &str, value: Value) -> Value {
    let mut map = Map::new();
    map.insert(key.to_string(), value);
    Value::Object(map)
}

/// Body of the synthetic PEM private key block. Not a real key.
const FAKE_PEM_BODY: &str = "MIIBOgIBAAJBAKj34GkxFhD90vcNLYLInFEX6Ppy1tPf9Cnzj4p4WGeKLs1Pt8Qu";

/// A synthetic mixed-case, digit-bearing blob of `len` characters.
fn fake_blob(len: usize) -> String {
    "aB3".repeat(len / 3 + 1).chars().take(len).collect()
}

/// A synthetic JWT: three base64url segments, the first starting with `eyJ`.
fn fake_jwt() -> String {
    format!(
        "eyJ{}.eyJ{}.{}",
        "a".repeat(20),
        "b".repeat(20),
        "c1".repeat(20)
    )
}

/// A synthetic, complete PEM private key block.
fn fake_pem() -> String {
    format!("-----BEGIN RSA PRIVATE KEY-----\n{FAKE_PEM_BODY}\n-----END RSA PRIVATE KEY-----")
}

/// A synthetic PEM private key header with no matching footer.
fn fake_unterminated_pem() -> String {
    format!("-----BEGIN PRIVATE KEY-----\n{}", "QUJD".repeat(20))
}

/// One synthetic sample per well-known API key prefix the redactor documents.
fn api_key_samples() -> Vec<String> {
    vec![
        format!("sk-{}", fake_blob(40)),
        format!("ghp_{}", "a1B2c3D4".repeat(5)),
        format!("gho_{}", "a1B2c3D4".repeat(5)),
        format!("github_pat_{}", "a1B2c3D4".repeat(5)),
        format!("xoxb-{}", "1234567890abcdef".repeat(2)),
        // The AWS documentation example access key id.
        "AKIAIOSFODNN7EXAMPLE".to_string(),
        format!("AIza{}", "a1B2c3D4".repeat(4)),
    ]
}

/// One planted secret: a label, the text carrying it and the substring that must not survive.
struct Planted {
    /// Which class of secret this is.
    label: &'static str,
    /// Text carrying the secret.
    text: String,
    /// Substring that must be gone after redaction.
    needle: String,
}

/// Every class of secret the redactor documents, one planted sample each.
fn planted_secrets() -> Vec<Planted> {
    let mut planted = vec![
        Planted {
            label: "http bearer credential",
            text: format!("Authorization: Bearer {}", fake_blob(40)),
            needle: fake_blob(40),
        },
        Planted {
            label: "http basic credential",
            text: "Authorization: Basic dXNlcjpwYXNzd29yZA==".to_string(),
            needle: "dXNlcjpwYXNzd29yZA==".to_string(),
        },
        Planted {
            label: "json web token",
            text: format!("the session cookie carried {}", fake_jwt()),
            needle: fake_jwt(),
        },
        Planted {
            label: "pem private key block",
            text: format!("key material follows: {}", fake_pem()),
            needle: FAKE_PEM_BODY.to_string(),
        },
        Planted {
            label: "unterminated pem private key block",
            text: fake_unterminated_pem(),
            needle: "QUJD".repeat(20),
        },
        Planted {
            label: "url userinfo credentials",
            text: "https://user:pass@example.test/path".to_string(),
            needle: "user:pass".to_string(),
        },
        Planted {
            label: "url userinfo access token",
            text: "https://ghp_abcdefghijklmnop@example.test/x".to_string(),
            needle: "ghp_abcdefghijklmnop".to_string(),
        },
        Planted {
            label: "query string secret",
            text: "?token=abc123&page=2".to_string(),
            needle: "abc123".to_string(),
        },
        Planted {
            label: "assignment secret",
            text: "password: hunter2".to_string(),
            needle: "hunter2".to_string(),
        },
        Planted {
            label: "json assignment secret",
            text: r#"{"api_key": "abcdef123456", "state": "online"}"#.to_string(),
            needle: "abcdef123456".to_string(),
        },
        Planted {
            label: "camelCase private key assignment",
            text: "?privateKey=abcdef123456&page=2".to_string(),
            needle: "abcdef123456".to_string(),
        },
        Planted {
            label: "kebab-case private key assignment",
            text: "private-key=abcdef123456".to_string(),
            needle: "abcdef123456".to_string(),
        },
        Planted {
            label: "concatenated private key assignment",
            text: "privatekey=abcdef123456".to_string(),
            needle: "abcdef123456".to_string(),
        },
        Planted {
            label: "ipv4 address",
            text: "host 192.0.2.10 port 8080".to_string(),
            needle: "192.0.2.10".to_string(),
        },
        Planted {
            label: "ipv4 address in a sentence",
            text: "the peer at 198.51.100.7 answered.".to_string(),
            needle: "198.51.100.7".to_string(),
        },
        Planted {
            label: "ipv6 address",
            text: "addr 2001:db8::1 end".to_string(),
            needle: "2001:db8::1".to_string(),
        },
        Planted {
            label: "ipv6 address, full form",
            text: "addr 2001:0db8:85a3:0000:0000:8a2e:0370:7334 end".to_string(),
            needle: "2001:0db8:85a3:0000:0000:8a2e:0370:7334".to_string(),
        },
        Planted {
            label: "high-entropy token blob",
            text: format!("prefix {} suffix", fake_blob(48)),
            needle: fake_blob(48),
        },
    ];
    for sample in api_key_samples() {
        planted.push(Planted {
            label: "well-known api key prefix",
            text: format!("value={sample} end"),
            needle: sample,
        });
    }
    planted
}

/// Text that carries nothing secret-like and must survive redaction byte for byte.
fn benign_corpus() -> Vec<&'static str> {
    vec![
        "The diagnostics adapter observed forty two events on the bus.",
        "Nothing unusual happened during the last evaluation tick.",
        "state changed from online to stale at the next tick",
        "the quick brown fox jumps over the lazy dog again and again",
        "2026-12-01",
        "2026-12-01T12:34:56Z",
        "2026-12-01T12:34:56.123456789Z",
        "2026-12-01T12:34:56.123456789+00:00",
        "2026-12-01T12:34:56-05:00",
        "21:40:00",
        "09:15:30.250",
        "thing-a",
        "abc123",
        "Online",
        "totem-adapter-diagnostics",
        "0.1.0",
        "sensor.reading@1",
        "device.health@1",
        "system.health@1",
        "diagnostics.export.request@1",
        "/test/thing-a",
        "/test/thing-b/sensor",
        "0192f3a4-1234-7abc-8def-0123456789ab#1",
        // 64-character lowercase hex digests: long, but with no uppercase letter.
        "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
        "0000000000000000000000000000000000000000000000000000000000000000",
    ]
}

/// Key spellings that must be treated as sensitive.
///
/// Every multi-word fragment is listed in all four spellings the redactor promises: snake_case,
/// concatenated lowercase, camelCase and kebab-case.
const SENSITIVE_KEYS: &[&str] = &[
    "password",
    "PassWord",
    "PASSWORD",
    "passwd",
    "passphrase",
    "passphraseHint",
    "secret",
    "clientSecret",
    "client_secret",
    "clientsecret",
    "CLIENT-SECRET",
    "client-secret",
    "api_key",
    "api-key",
    "apiKey",
    "APIKey",
    "apikey",
    "authorization",
    "Authorization",
    "auth",
    "authHeader",
    "X-Auth-Header",
    "credential",
    "credentialId",
    "cookie",
    "cookieJar",
    "session",
    "sessionId",
    "session_id",
    "sessionid",
    "session-id",
    "private_key",
    "PRIVATE_KEY",
    "privateKey",
    "privatekey",
    "private-key",
    "PRIVATE-KEY",
    "bearer",
    "bearerToken",
    "refresh",
    "refresh_token",
    "refreshToken",
    "refreshtoken",
    "refresh-token",
    "access",
    "accessToken",
    "access_token",
    "accesstoken",
    "access-token",
    "vault",
    "vaultPath",
    "pin",
    "pinCode",
    "otp",
    "otpCode",
    "totp",
    "totpCode",
    "signature",
    "signatureBytes",
    "seed",
    "seedPhrase",
    "mnemonic",
    "mnemonicWords",
    "token",
    "TOKEN",
    // The bare `key`, `psk`, `pwd`, `pass`, `passcode`, `dsk` and `license` fragments, and the
    // compound names built from them in all four spellings.
    "key",
    "KEY",
    "keys",
    "monkey",
    "encryption_key",
    "encryptionkey",
    "encryptionKey",
    "encryption-key",
    "ENCRYPTION_KEY",
    "network_key",
    "networkkey",
    "networkKey",
    "network-key",
    "NETWORK_KEY",
    "psk",
    "PSK",
    "pre_shared_key",
    "pwd",
    "PWD",
    "pass",
    "passcode",
    "passCode",
    "PASSCODE",
    "dsk",
    "license",
    "licenseKey",
    "license_key",
    "license-key",
];

/// Key spellings that must not be treated as sensitive.
///
/// `key`, `keys` and `monkey` used to sit here; the bare `key` fragment now makes them sensitive,
/// which is the deliberate conservative over-matching the redactor documents.
const BENIGN_KEYS: &[&str] = &[
    "subject_path",
    "subject_thing_id",
    "state",
    "last_seen",
    "first_seen",
    "missed_intervals",
    "observed_events",
    "last_schema",
    "schema",
    "path",
    "generated_at",
    "evaluated_at",
    "bundle_version",
    "adapter",
    "adapter_version",
    "policy",
    "online",
    "stale",
    "offline",
    "uptime_ms",
    "distinct_paths",
    "distinct_schemas",
    "tracked_subjects",
    "evicted_subjects",
    "patterns",
    "redacted_fields",
    "truncated_strings",
    "policy_version",
    "stale_after_ms",
    "offline_after_ms",
    "expected_interval_ms",
    "max_tracked",
    "observed_facts",
    "observed_requests",
    "observed_responses",
    "kind",
    "retained",
    "safety",
    "count",
    "name",
    "version",
    "id",
    "value",
    "unit",
    "temperature",
    "ok",
    "include_subjects",
    "max_subjects",
    "bundle",
];

/// Every key a serialised bundle is allowed to carry, at any depth.
const ALLOWED_BUNDLE_KEYS: &[&str] = &[
    "adapter",
    "adapter_version",
    "bundle_version",
    "bus",
    "distinct_paths",
    "distinct_schemas",
    "evaluated_at",
    "expected_interval_ms",
    "evicted_subjects",
    "first_seen",
    "generated_at",
    "last_schema",
    "last_seen",
    "max_tracked",
    "missed_intervals",
    "observed_events",
    "observed_facts",
    "observed_requests",
    "observed_responses",
    "offline",
    "offline_after_ms",
    "online",
    "patterns",
    "policy",
    "policy_version",
    "redacted_fields",
    "redaction",
    "stale",
    "stale_after_ms",
    "state",
    "subject_path",
    "subject_thing_id",
    "subjects",
    "system",
    "tracked_subjects",
    "truncated_strings",
    "uptime_ms",
];

/// The exact top-level keys of a serialised bundle, sorted.
const TOP_LEVEL_KEYS: &[&str] = &[
    "adapter",
    "adapter_version",
    "bundle_version",
    "bus",
    "generated_at",
    "policy",
    "redaction",
    "subjects",
    "system",
];

// ---------------------------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------------------------

/// Collects every object key in `value`, at any depth.
fn collect_keys(value: &Value, out: &mut BTreeSet<String>) {
    match value {
        Value::Object(entries) => {
            for (key, entry) in entries {
                out.insert(key.clone());
                collect_keys(entry, out);
            }
        }
        Value::Array(items) => {
            for item in items {
                collect_keys(item, out);
            }
        }
        _ => {}
    }
}

/// Asserts every string in `value` is already clean and stable under redaction.
fn assert_strings_clean(value: &Value) {
    match value {
        Value::Object(entries) => {
            for entry in entries.values() {
                assert_strings_clean(entry);
            }
        }
        Value::Array(items) => {
            for item in items {
                assert_strings_clean(item);
            }
        }
        Value::String(text) => {
            assert!(
                !contains_secret_like(text),
                "secret-like content survived in {text:?}"
            );
            assert_eq!(
                redact_text(text),
                *text,
                "string is not a redaction fixed point"
            );
        }
        _ => {}
    }
}

/// A value nested `depth` arrays deep around the string `leaf`.
fn nested_array(depth: usize) -> Value {
    let mut value = Value::String("leaf".to_string());
    for _ in 0..depth {
        value = Value::Array(vec![value]);
    }
    value
}

/// A value nested `depth` objects deep around the string `leaf`, under a benign key.
fn nested_object(depth: usize) -> Value {
    let mut value = Value::String("leaf".to_string());
    for _ in 0..depth {
        value = json!({ "next": value });
    }
    value
}

/// Returns how many array levels `value` walks before it stops being an array, and that value.
fn walk_arrays(value: &Value) -> (usize, &Value) {
    let mut cursor = value;
    let mut depth = 0usize;
    while let Value::Array(items) = cursor {
        let Some(first) = items.first() else {
            break;
        };
        cursor = first;
        depth = depth.saturating_add(1);
    }
    (depth, cursor)
}

/// Returns how many object levels `value` walks before it stops being an object, and that value.
fn walk_objects(value: &Value) -> (usize, &Value) {
    let mut cursor = value;
    let mut depth = 0usize;
    while let Value::Object(entries) = cursor {
        let Some((_, next)) = entries.iter().next() else {
            break;
        };
        cursor = next;
        depth = depth.saturating_add(1);
    }
    (depth, cursor)
}

/// Deterministic pseudo-random generator, so the hostile corpus never varies between runs.
struct Lcg(u64);

impl Lcg {
    /// Next value in the sequence.
    fn next(&mut self) -> u32 {
        self.0 = self
            .0
            .wrapping_mul(6_364_136_223_846_793_005)
            .wrapping_add(1_442_695_040_888_963_407);
        (self.0 >> 33) as u32
    }
}

/// Hand-built adversarial strings: huge, separator-only, control characters, invalid-looking
/// base64, repeated secret prefixes, unicode with combining marks and emoji.
fn hostile_strings() -> Vec<String> {
    vec![
        String::new(),
        " ".to_string(),
        "a".repeat(200_000),
        "é".repeat(50_000),
        fake_blob(100_000),
        "1.2.3.4".repeat(20_000),
        "2001:db8::".repeat(20_000),
        "token=".repeat(20_000),
        "::::::".to_string(),
        "......".to_string(),
        "//////".to_string(),
        "@@@@@@".to_string(),
        "======".to_string(),
        "------".to_string(),
        "______".to_string(),
        " \t\n\r".to_string(),
        "1.2.3.4.5.6.7.8.9.10.11".to_string(),
        "1:2:3:4:5:6:7:8".to_string(),
        "sk-".repeat(64),
        "eyJ".repeat(64),
        "ghp_".repeat(64),
        "AKIA".repeat(64),
        "xoxb-".repeat(64),
        "-----BEGIN".repeat(32),
        "PRIVATE KEY-----".repeat(32),
        "-----END".repeat(32),
        "-----BEGIN PRIVATE KEY-----".repeat(8),
        "\u{0}\u{1}\u{2}\u{7}\u{8}\u{1b}[31m\u{7f}".to_string(),
        "====".to_string(),
        "A=".to_string(),
        "!!!!".to_string(),
        "%%%".to_string(),
        "Zm9v!!".to_string(),
        "eyJ!!!.eyJ???.zzz".to_string(),
        "e\u{301}\u{301}\u{301}".to_string(),
        "🦀🦀🦀".to_string(),
        "\u{200b}\u{200d}\u{feff}".to_string(),
        "à̐éö̲".to_string(),
        "日本語テキスト".to_string(),
        "\u{10ffff}".to_string(),
        format!("{}sk-{}", "e\u{301}".repeat(40), fake_blob(40)),
        r#"{"a":"b","c":[1,2,{"d":"token=abc"}]}"#.to_string(),
        r#"{"password":"hunter2","nested":{"secret":[1,2,3]}}"#.to_string(),
        format!("https://{}@{}", "a".repeat(200), "b".repeat(200)),
        format!(
            "{}?token={}&password={}",
            "a".repeat(400),
            "b".repeat(400),
            "c".repeat(400)
        ),
        "\\\"\\\"".to_string(),
        "%00%0d%0a".to_string(),
        "-----BEGIN PRIVATE KEY-----\n".to_string(),
        "-----END PRIVATE KEY-----".to_string(),
        // Adjacent fixed-length credentials: a word-boundary anchored pattern only unlocks one of
        // them per pass, so these are what the redactor's convergence guarantee is for.
        "AKIAIOSFODNN7EXAMPLE".repeat(17),
        "AKIAIOSFODNN7EXAMPLE".repeat(20),
        "AKIAIOSFODNN7EXAMPLE".repeat(32),
        "AKIAIOSFODNN7EXAMPLE".repeat(33),
        "AKIAIOSFODNN7EXAMPLE".repeat(64),
        format!("{}AKIAIOSFODNN7EXAMPLE", "AKIAIOSFODNN7EXAMPLE".repeat(20)),
        "AKIAIOSFODNN7EXAMPLE".repeat(20).to_uppercase(),
        format!("{}ghp_{}", "ghp_".repeat(20), "a1B2c3D4".repeat(5)),
        // Addresses glued to an out-of-range group or to leading hex digits.
        "300.192.0.2.20".to_string(),
        "v1.300.198.51.100.7".to_string(),
        "face2001:db8:1:2:3:4:5:6".to_string(),
        // A value that opens with a delimiter, and a marker used as a decoy.
        "password=(hunter2)".to_string(),
        "token=[redacted]hunter2".to_string(),
        "password=abc,def".to_string(),
        r#"{"password": "abc:def;ghi"}"#.to_string(),
        // A long path whose middle segment is a blob.
        "/test/thing-a/aB3cD4eF5gH6iJ7kL8mN9oP0qR1sT2uV3wX4yZ5aB3/thing-b".to_string(),
        // A long run that hides a blob past the truncation point.
        format!("{}{}{}", "a".repeat(450), fake_blob(120), "b".repeat(400)),
    ]
}

/// A few thousand deterministic pseudo-random strings assembled from redaction-relevant pieces.
fn hostile_random_strings() -> Vec<String> {
    let pool = [
        "a",
        "B",
        "3",
        "-",
        "_",
        "/",
        "+",
        "=",
        ":",
        ".",
        "@",
        "?",
        "&",
        "\"",
        "'",
        "[",
        "]",
        "{",
        "}",
        "(",
        ")",
        " ",
        "\n",
        "\t",
        "\u{0}",
        "é",
        "🦀",
        "::",
        "1.2.3.4",
        "sk-",
        "eyJ",
        "-----BEGIN",
        "PRIVATE KEY-----",
        "bearer ",
        "basic ",
        "token=",
        "password:",
        "api_key=",
        "2001:db8:",
        "ghp_",
        "AKIA",
        "AIza",
        "xoxb-",
        "\u{301}",
        "\u{200b}",
        "%",
        "\\",
        "#",
    ];
    let mut rng = Lcg(0x0bad_c0de_1234_5678);
    let mut out = Vec::with_capacity(3_000);
    for _ in 0..3_000 {
        let len = (rng.next() % 160) as usize;
        let mut text = String::new();
        for _ in 0..len {
            let index = (rng.next() as usize) % pool.len();
            text.push_str(pool[index]);
        }
        out.push(text);
    }
    out
}

// ---------------------------------------------------------------------------------------------
// 1. Every class of secret is removed
// ---------------------------------------------------------------------------------------------

#[test]
fn redact_text_removes_every_class_of_secret() {
    for planted in planted_secrets() {
        let scrubbed = redact_text(&planted.text);
        assert!(
            !scrubbed.contains(&planted.needle),
            "{}: {:?} survived as {scrubbed:?}",
            planted.label,
            planted.needle
        );
        assert!(
            scrubbed.contains(REDACTED),
            "{}: no redaction marker in {scrubbed:?}",
            planted.label
        );
        assert!(
            scrubbed.len() <= MAX_STRING_BYTES,
            "{}: output is {} bytes",
            planted.label,
            scrubbed.len()
        );
    }
}

#[test]
fn redact_text_keeps_the_shape_around_a_removed_secret() {
    // The key, the separator and the quoting survive, so a JSON document stays well formed.
    assert_eq!(
        redact_text(r#"{"password": "hunter2", "state": "online"}"#),
        r#"{"password": "[redacted]", "state": "online"}"#
    );
    assert_eq!(
        redact_text("?token=abc123&page=2"),
        "?token=[redacted]&page=2"
    );
    // Non-sensitive query parameters are untouched.
    assert_eq!(redact_text("?page=2&limit=10"), "?page=2&limit=10");
    // The URL scheme survives so the shape of the address stays readable.
    assert_eq!(
        redact_text("https://user:pass@example.test/path"),
        "https://[redacted]@example.test/path"
    );
    // A trailing sentence dot does not hide an address.
    assert_eq!(redact_text("at 203.0.113.5."), "at [redacted].");
}

#[test]
fn redact_text_scrubs_every_new_key_fragment_spelling() {
    for (key, value) in [
        ("encryption_key", "abc123"),
        ("encryptionKey", "abc123"),
        ("encryption-key", "abc123"),
        ("network_key", "0102030405"),
        ("psk", "hunter2"),
        ("pwd", "hunter2"),
        ("passcode", "123456"),
        ("key", "hunter2"),
        ("dsk", "abc"),
        ("license", "abc"),
    ] {
        let scrubbed = redact_text(&format!("{key}={value}"));
        assert_eq!(
            scrubbed,
            format!("{key}={REDACTED}"),
            "{key} must be treated as a credential"
        );
        assert!(contains_secret_like(&format!("{key}={value}")));
        assert!(!contains_secret_like(&scrubbed), "{scrubbed}");
    }

    // A hex network key under a sensitive name is caught, even though a bare hex digest is not.
    let hex_key = "0102030405060708090a0b0c0d0e0f10";
    assert_eq!(
        redact_text(&format!("network_key: {hex_key}")),
        "network_key: [redacted]"
    );
}

#[test]
fn redact_text_ends_a_quoted_value_at_its_closing_quote() {
    assert_eq!(
        redact_text(r#"{"password": "abc:def;ghi"}"#),
        r#"{"password": "[redacted]"}"#
    );
    // The quoting survives, so the document is still well formed.
    let scrubbed = redact_text(r#"{"password": "abc:def;ghi", "state": "online"}"#);
    assert_eq!(scrubbed, r#"{"password": "[redacted]", "state": "online"}"#);
    assert!(serde_json::from_str::<Value>(&scrubbed).is_ok(), "{scrubbed}");
}

#[test]
fn redact_text_ends_an_unquoted_value_at_the_line_or_the_next_ampersand() {
    // A delimiter inside the value must not end it.
    assert_eq!(redact_text("password=abc,def"), "password=[redacted]");
    assert_eq!(redact_text("password=abc;def"), "password=[redacted]");
    // A value that opens with a delimiter is not empty: the token behind it is the value.
    assert_eq!(redact_text("password=(hunter2)"), "password=([redacted]");
    // A query parameter keeps the parameters that follow it.
    assert_eq!(redact_text("?token=abc&page=2"), "?token=[redacted]&page=2");
    assert_eq!(
        redact_text("?page=2&token=abc&limit=10"),
        "?page=2&token=[redacted]&limit=10"
    );
    // Only the line the assignment sits on is affected.
    assert_eq!(
        redact_text("password=abc\nstate=online"),
        "password=[redacted]\nstate=online"
    );
    // A decoy marker does not hide a secret behind it.
    assert_eq!(redact_text("token=[redacted]hunter2"), "token=[[redacted]");
    for input in [
        "password=abc,def",
        "password=(hunter2)",
        "?token=abc&page=2",
        "token=[redacted]hunter2",
    ] {
        let scrubbed = redact_text(input);
        assert!(!contains_secret_like(&scrubbed), "{input} -> {scrubbed}");
        assert_eq!(redact_text(&scrubbed), scrubbed, "{input}");
    }
}

#[test]
fn redact_text_removes_an_address_behind_an_out_of_range_group() {
    assert_eq!(redact_text("300.192.0.2.20"), "300.[redacted]");
    assert_eq!(redact_text("v1.300.198.51.100.7"), "v1.300.[redacted]");
    assert_eq!(
        redact_text("addr face2001:db8:1:2:3:4:5:6 end"),
        "addr [redacted] end"
    );
    for sample in [
        "300.192.0.2.20",
        "v1.300.198.51.100.7",
        "addr face2001:db8:1:2:3:4:5:6 end",
    ] {
        let scrubbed = redact_text(sample);
        assert!(!contains_secret_like(&scrubbed), "{sample} -> {scrubbed}");
        assert_eq!(redact_text(&scrubbed), scrubbed, "{sample}");
    }
}

#[test]
fn redact_text_redacts_a_long_path_segment_by_segment() {
    // `/` is not part of the blob alphabet, so the path keeps its shape and only the blob segment
    // is replaced instead of the whole path collapsing into a single marker.
    let path = "/test/thing-a/aB3cD4eF5gH6iJ7kL8mN9oP0qR1sT2uV3wX4yZ5aB3/thing-b";
    let scrubbed = redact_text(path);
    assert_eq!(scrubbed, "/test/thing-a/[redacted]/thing-b");
    assert!(!contains_secret_like(&scrubbed), "{scrubbed}");
    assert_eq!(redact_text(&scrubbed), scrubbed);
}

#[test]
fn adjacent_fixed_length_credentials_all_end_redacted() {
    // A word-boundary anchored pattern with a fixed-length tail only unlocks one adjacent match per
    // pass. Whatever the bounded passes leave behind must never be returned as if it were clean.
    for count in [17usize, 20, 32, 64] {
        let text = "AKIAIOSFODNN7EXAMPLE".repeat(count);
        let scrubbed = redact_text(&text);
        assert!(!scrubbed.contains("AKIA"), "{count} ids left residue: {scrubbed}");
        assert!(
            scrubbed.contains(REDACTED),
            "{count} ids produced no marker: {scrubbed}"
        );
        assert!(
            !contains_secret_like(&scrubbed),
            "{count} ids still trip the detector: {scrubbed}"
        );
        assert_eq!(redact_text(&scrubbed), scrubbed, "{count} ids");
        assert!(scrubbed.len() <= MAX_STRING_BYTES, "{count} ids");
    }
}

#[test]
fn a_bundle_field_full_of_adjacent_credentials_serialises_clean() {
    // 33 concatenated access key ids: long enough that a per-pass redactor would leave residue, and
    // short enough that truncation never interferes.
    let ids = "AKIAIOSFODNN7EXAMPLE".repeat(33);
    let dirty = SubjectHealth {
        subject_path: format!("/test/{ids}"),
        subject_thing_id: format!("thing@{ids}"),
        state: HealthState::Online,
        last_seen: at("2026-01-01T00:00:30Z"),
        missed_intervals: 0,
        observed_events: 3,
        last_schema: Some(format!("sensor.reading@1?api_key={ids}")),
    };
    let built = bundle_with(&[dirty]);
    let text = built.to_json().expect("a redacted bundle serialises");
    assert!(!text.contains("AKIA"), "{text}");
    assert!(!contains_secret_like(&text), "{text}");
    // The serialiser's own defence-in-depth net reaches the same clean document.
    let parsed: Value = serde_json::from_str(&text).expect("the bundle is JSON");
    let scrubbed = redact_value(&parsed);
    assert_eq!(scrubbed, parsed, "the bundle must already be a redaction fixed point");
}

#[test]
fn redact_text_scrubs_every_private_key_spelling() {
    for key in [
        "private_key",
        "privatekey",
        "privateKey",
        "private-key",
        "PRIVATE_KEY",
        "PRIVATE-KEY",
    ] {
        let scrubbed = redact_text(&format!("{key}=abcdef123456"));
        assert_eq!(
            scrubbed,
            format!("{key}={REDACTED}"),
            "{key} must be treated as a credential"
        );
        assert!(contains_secret_like(&format!("{key}=abcdef123456")));
        assert!(!contains_secret_like(&scrubbed), "{scrubbed}");

        let json_scrubbed = redact_text(&format!(r#"{{"{key}": "abcdef123456"}}"#));
        assert_eq!(json_scrubbed, format!(r#"{{"{key}": "{REDACTED}"}}"#));
    }

    // The key, the separator and the other parameters survive.
    assert_eq!(
        redact_text("?privateKey=abc123&page=2"),
        "?privateKey=[redacted]&page=2"
    );
    assert_eq!(
        redact_text("?private-key=abc123&page=2"),
        "?private-key=[redacted]&page=2"
    );
}

#[test]
fn redact_value_replaces_every_private_key_spelling_wholesale() {
    let nested = json!({ "deep": [1, 2, 3] });
    for key in [
        "private_key",
        "privatekey",
        "privateKey",
        "private-key",
        "PRIVATE_KEY",
        "PRIVATE-KEY",
    ] {
        let redacted = redact_value(&object_with(key, nested.clone()));
        assert_eq!(
            redacted.get(key).cloned().unwrap_or(Value::Null),
            json!(REDACTED),
            "{key:?} must lose its whole value"
        );
    }

    // A neighbour under a benign key is untouched.
    let value = json!({
        "privateKey": { "nested": "abc" },
        "private-key": [1, 2, 3],
        "subject_path": "/test/thing-a",
    });
    let redacted = redact_value(&value);
    assert_eq!(redacted["privateKey"], json!(REDACTED));
    assert_eq!(redacted["private-key"], json!(REDACTED));
    assert_eq!(redacted["subject_path"], json!("/test/thing-a"));
}

// ---------------------------------------------------------------------------------------------
// 2. Benign text is untouched
// ---------------------------------------------------------------------------------------------

#[test]
fn redact_text_leaves_benign_text_untouched() {
    for sample in benign_corpus() {
        assert_eq!(
            redact_text(sample),
            sample,
            "{sample:?} must survive verbatim"
        );
    }
}

// ---------------------------------------------------------------------------------------------
// 3. redact_value
// ---------------------------------------------------------------------------------------------

#[test]
fn redact_value_replaces_sensitive_keys_wholesale() {
    let value = json!({
        "password": 1234,
        "token": { "nested": { "deeper": "abc" } },
        "cookie": [ { "a": 1 }, { "b": 2 } ],
        "secret": null,
        "api_key": true,
        "client_secret": [1, 2, 3],
        "subject_path": "/test/thing-a",
        "count": 7,
        "flag": true,
        "nothing": null,
        "rows": [ { "host": "192.0.2.10" }, "2001:db8::1", 12 ],
    });
    let before = value.clone();
    let redacted = redact_value(&value);

    // Sensitive keys lose their whole value, whatever its type.
    assert_eq!(redacted["password"], json!(REDACTED));
    assert_eq!(redacted["token"], json!(REDACTED));
    assert_eq!(redacted["cookie"], json!(REDACTED));
    assert_eq!(redacted["secret"], json!(REDACTED));
    assert_eq!(redacted["api_key"], json!(REDACTED));
    assert_eq!(redacted["client_secret"], json!(REDACTED));

    // Non-sensitive keys keep their value and their structure.
    assert_eq!(redacted["subject_path"], json!("/test/thing-a"));
    assert_eq!(redacted["count"], json!(7));
    assert_eq!(redacted["flag"], json!(true));
    assert_eq!(redacted["nothing"], Value::Null);

    // Arrays recurse: the shape survives and only the secret strings are replaced.
    let rows = redacted["rows"]
        .as_array()
        .cloned()
        .expect("rows is an array");
    assert_eq!(rows.len(), 3);
    assert_eq!(rows[0]["host"], json!(REDACTED));
    assert_eq!(rows[1], json!(REDACTED));
    assert_eq!(rows[2], json!(12));

    // The input is never mutated.
    assert_eq!(value, before);
}

#[test]
fn redact_value_is_bounded_in_depth() {
    let deep_array = redact_value(&nested_array(200));
    let (array_depth, array_leaf) = walk_arrays(&deep_array);
    // `redact_value` documents a depth bound of 32; anything deeper becomes the marker.
    assert!(
        array_depth <= 32,
        "array depth {array_depth} is not bounded"
    );
    assert_eq!(*array_leaf, json!(REDACTED));

    let deep_object = redact_value(&nested_object(200));
    let (object_depth, object_leaf) = walk_objects(&deep_object);
    assert!(
        object_depth <= 32,
        "object depth {object_depth} is not bounded"
    );
    assert_eq!(*object_leaf, json!(REDACTED));

    // A hostile mix of arrays and objects is bounded the same way.
    let mut mixed = Value::String("leaf".to_string());
    for index in 0..200usize {
        mixed = if index % 2 == 0 {
            Value::Array(vec![mixed])
        } else {
            json!({ "next": mixed })
        };
    }
    assert_strings_clean(&redact_value(&mixed));
}

#[test]
fn redact_value_is_deterministic() {
    let value = json!({
        "b": { "z": "192.0.2.10", "a": "x" },
        "a": [1, 2, { "k": "2001:db8::1" }],
        "token": "abc",
        "note": "Bearer aB3aB3aB3aB3aB3aB3",
    });
    let first = redact_value(&value);
    let second = redact_value(&value);
    assert_eq!(first, second);
    assert_eq!(first.to_string(), second.to_string());
}

// ---------------------------------------------------------------------------------------------
// 4. is_sensitive_key agrees with redact_value
// ---------------------------------------------------------------------------------------------

#[test]
fn is_sensitive_key_matches_every_sensitive_spelling() {
    for key in SENSITIVE_KEYS {
        assert!(is_sensitive_key(key), "{key:?} must be sensitive");
    }
}

#[test]
fn is_sensitive_key_leaves_benign_keys_alone() {
    for key in BENIGN_KEYS {
        assert!(!is_sensitive_key(key), "{key:?} must not be sensitive");
    }
    assert!(!is_sensitive_key(""));
}

#[test]
fn is_sensitive_key_agrees_with_redact_value() {
    let nested = json!({ "deep": [1, 2, 3] });

    for key in SENSITIVE_KEYS {
        let redacted = redact_value(&object_with(key, nested.clone()));
        let got = redacted.get(*key).cloned().unwrap_or(Value::Null);
        assert_eq!(
            got,
            json!(REDACTED),
            "{key:?} is sensitive, so redact_value must replace its whole value"
        );
    }

    for key in BENIGN_KEYS {
        let redacted = redact_value(&object_with(key, nested.clone()));
        let got = redacted.get(*key).cloned().unwrap_or(Value::Null);
        assert_eq!(
            got, nested,
            "{key:?} is not sensitive, so redact_value must keep its value"
        );
    }
}

// ---------------------------------------------------------------------------------------------
// 5. contains_secret_like
// ---------------------------------------------------------------------------------------------

#[test]
fn the_detector_fires_on_every_planted_secret_and_is_quiet_after_redaction() {
    for planted in planted_secrets() {
        assert!(
            contains_secret_like(&planted.text),
            "{}: the detector must fire on {:?}",
            planted.label,
            planted.text
        );
        let scrubbed = redact_text(&planted.text);
        assert!(
            !contains_secret_like(&scrubbed),
            "{}: the detector still fires on {scrubbed:?}",
            planted.label
        );
    }
}

#[test]
fn the_detector_is_quiet_on_the_benign_corpus() {
    for sample in benign_corpus() {
        assert!(!contains_secret_like(sample), "{sample:?} must look clean");
    }
    assert!(!contains_secret_like(""));
}

// ---------------------------------------------------------------------------------------------
// 6. The exporter fails closed
// ---------------------------------------------------------------------------------------------

#[test]
fn a_bundle_carrying_planted_secrets_serialises_without_them() {
    let bearer = fake_blob(40);
    let api_key = format!("sk-{}", fake_blob(40));
    let dirty = SubjectHealth {
        subject_path: format!("/test/{}/thing-a", fake_pem()),
        subject_thing_id: format!("thing@Bearer {bearer}"),
        state: HealthState::Online,
        last_seen: at("2026-01-01T00:00:30Z"),
        missed_intervals: 0,
        observed_events: 3,
        last_schema: Some(format!("sensor.reading@1?api_key={api_key}")),
    };

    let built = bundle_with(&[dirty]);
    assert!(built.redaction.redacted_fields >= 3);

    let text = built.to_json().expect("a redacted bundle serialises");
    for needle in [FAKE_PEM_BODY, bearer.as_str(), api_key.as_str()] {
        assert!(
            !text.contains(needle),
            "{needle:?} survived into the bundle"
        );
    }
    assert!(text.contains(REDACTED));
    assert!(!contains_secret_like(&text), "{text}");
}

#[test]
fn the_detector_is_strict_on_a_hand_built_bundle_document() {
    // A bundle-shaped document that skipped `build_bundle`: the detector must refuse it.
    let dirty = r#"{
  "bundle_version": 1,
  "adapter": "totem-adapter-diagnostics",
  "subjects": [
    {
      "subject_path": "/test/thing-a",
      "note": "token=abc123",
      "host": "192.0.2.10"
    }
  ]
}"#;
    assert!(contains_secret_like(dirty));

    // The serialiser's defence-in-depth net is what stands between that document and the bus.
    let parsed: Value = serde_json::from_str(dirty).expect("hand-built document parses");
    let scrubbed = redact_value(&parsed);
    let text = serde_json::to_string_pretty(&scrubbed).expect("scrubbed document serialises");
    assert!(!text.contains("abc123"), "{text}");
    assert!(!text.contains("192.0.2.10"), "{text}");
    assert!(!contains_secret_like(&text), "{text}");

    // The fail-closed refusal carries a stable code for `adapter.error@1`.
    //
    // This branch is unreachable through the public API, and that is the point: `redact_text` is a
    // guaranteed fixed point of its own stages, so `contains_secret_like` can never fire on
    // anything `redact_value` produced. The assertion below therefore pins only the error's shape;
    // the property that makes the gate redundant is asserted by
    // `adjacent_fixed_length_credentials_all_end_redacted`,
    // `a_bundle_field_full_of_adjacent_credentials_serialises_clean` and
    // `hostile_strings_never_panic_and_always_end_clean`. The gate stays as defence in depth for a
    // string that reaches the exporter without passing through the redactor at all.
    let refused =
        DiagnosticsError::RedactionFailed("secret-like content survived redaction".to_string());
    assert_eq!(refused.code(), "redaction_failed");
    assert!(refused.to_string().contains("redaction self-check failed"));
}

#[test]
fn a_bundle_built_from_scrubbed_inputs_serialises_cleanly() {
    let built = bundle_with(&[subject("/test/thing-a"), subject("/test/thing-b")]);
    let text = built.to_json().expect("a clean bundle serialises");
    assert!(!contains_secret_like(&text), "{text}");
    assert!(!text.contains(REDACTED));
    assert_eq!(built.bundle_version, BUNDLE_VERSION);
    assert_eq!(built.redaction.redacted_fields, 0);
    assert_eq!(built.redaction.truncated_strings, 0);

    // The same bundle serialises the same way through the capped entry point.
    let capped = built
        .to_json_with_limit(MAX_BUNDLE_BYTES)
        .expect("a clean bundle fits the adapter cap");
    assert_eq!(capped, text);
}

#[test]
fn the_serialiser_scrubs_a_bundle_that_skipped_build_bundle() {
    let mut built = bundle_with(&[subject("/test/thing-a")]);
    built.adapter = "Bearer abcdefghijklmnop".to_string();
    built.subjects[0].subject_path = "/test/192.0.2.99/thing-a".to_string();
    built.subjects[0].last_schema = Some("sensor.reading@1?api_key=abcdef".to_string());

    let text = built.to_json().expect("the net scrubs the document");
    assert!(!text.contains("abcdefghijklmnop"), "{text}");
    assert!(!text.contains("192.0.2.99"), "{text}");
    assert!(!text.contains("api_key=abcdef"), "{text}");
    assert!(!contains_secret_like(&text), "{text}");
}

#[test]
fn a_bundle_scrubs_a_path_segment_by_segment() {
    // A high-entropy blob inside one segment is replaced; every other segment survives, so the row
    // still says which Thing it belongs to. Scrubbing the path as one string is what would let a
    // blob rule swallow the whole path.
    let blob = "aB3cD4eF5gH6iJ7kL8mN9oP0qR1sT2uV3wX4yZ5aB3";
    let mut row = subject("/test/thing-a");
    row.subject_path = format!("/test/thing-a/{blob}/thing-b");
    row.subject_thing_id = "thing-id-a".to_string();

    let built = bundle_with(&[row]);
    assert_eq!(
        built.subjects[0].subject_path,
        format!("/test/thing-a/{REDACTED}/thing-b")
    );
    assert_eq!(built.redaction.redacted_fields, 1);

    let text = built.to_json().expect("the bundle serialises");
    assert!(!text.contains(blob), "{text}");
    assert!(!contains_secret_like(&text), "{text}");
}

#[test]
fn a_long_mixed_case_path_is_never_replaced_whole() {
    // 40 or more characters mixing case and digits across segments: as a single string this is the
    // shape a blob rule would collapse into one marker, which would make the bundle unable to say
    // which Thing is offline.
    for path in [
        "/test/Floor2/LivingRoom/CeilingLight-North1",
        "/test/zwave/Controller1/node-12/BinarySwitch/endpoint-0",
    ] {
        let mut row = subject("/test/thing-a");
        row.subject_path = path.to_string();
        row.subject_thing_id = "thing-id-a".to_string();

        let built = bundle_with(&[row]);
        assert_eq!(
            built.subjects[0].subject_path, path,
            "{path} must keep its shape"
        );
        assert_eq!(built.redaction.redacted_fields, 0, "{path}");
        let text = built.to_json().expect("the bundle serialises");
        assert!(!contains_secret_like(&text), "{text}");
    }
}

#[test]
fn an_over_long_path_field_stays_bounded() {
    // Per-segment scrubbing bounds every segment, not the joined path, so the field bound is
    // re-applied to the rejoined text.
    let long = format!("/test/{}", vec!["segment"; 200].join("/"));
    assert!(long.len() > MAX_STRING_BYTES);
    let mut row = subject("/test/thing-a");
    row.subject_path = long.clone();
    row.subject_thing_id = "thing-id-a".to_string();

    let built = bundle_with(&[row]);
    assert!(
        built.subjects[0].subject_path.len() <= MAX_STRING_BYTES,
        "the path field must stay bounded, got {} bytes",
        built.subjects[0].subject_path.len()
    );
    assert_eq!(built.redaction.truncated_strings, 1);

    let text = built.to_json().expect("the bundle serialises");
    assert!(!contains_secret_like(&text), "{text}");
}

#[test]
fn the_bundles_own_metadata_never_trips_the_detector() {
    // The bundle carries its own field names and the redactor's pattern descriptions. None of them
    // may look secret-like, or the fail-closed gate would refuse every export.
    for description in redaction_patterns() {
        assert!(
            !contains_secret_like(description),
            "pattern description {description:?} must look clean"
        );
        assert_eq!(
            redact_text(description),
            *description,
            "pattern description {description:?} must survive redaction"
        );
    }

    let built = bundle_with(&[subject("/test/thing-a")]);
    let text = built.to_json().expect("a clean bundle serialises");
    assert!(!contains_secret_like(&text), "{text}");

    let value: Value = serde_json::from_str(&text).expect("the bundle is JSON");
    let mut keys = BTreeSet::new();
    collect_keys(&value, &mut keys);
    for key in &keys {
        assert!(
            !contains_secret_like(key),
            "field name {key:?} must look clean"
        );
        assert!(
            !is_sensitive_key(key),
            "field name {key:?} must not be a sensitive key"
        );
    }
}

#[test]
fn hostile_metadata_never_leaves_the_exporter_unredacted() {
    // Whatever reaches a bundle field, the exporter either emits a document the detector is quiet
    // on or refuses with `RedactionFailed`. It never emits something the detector still matches.
    let mut corpus = hostile_strings();
    corpus.extend(hostile_random_strings());

    for text in &corpus {
        let mut row = subject("/test/thing-a");
        row.subject_path = text.clone();
        row.subject_thing_id = text.clone();
        row.last_schema = Some(text.clone());
        let built = bundle_with(&[row]);
        match built.to_json() {
            Ok(document) => assert!(
                !contains_secret_like(&document),
                "secret-like content survived: {text:?} -> {document}"
            ),
            Err(err) => assert!(
                matches!(err, DiagnosticsError::RedactionFailed(_)),
                "unexpected refusal for {text:?}: {err}"
            ),
        }
    }
}

// ---------------------------------------------------------------------------------------------
// 7. Bundle hygiene: allowlisted metadata only
// ---------------------------------------------------------------------------------------------

#[test]
fn a_bundle_carries_only_allowlisted_metadata() {
    // Real tracker and collector state, produced from observations on the bus.
    let mut tracker = LivenessTracker::new(policy()).expect("the production policy validates");
    let mut collector = TelemetryCollector::new(8);
    for (path, schema, kind, millis) in [
        (
            "/test/thing-a",
            "sensor.reading@1",
            TelemetryKind::Fact,
            1_000i64,
        ),
        (
            "/test/thing-b",
            "sensor.reading@1",
            TelemetryKind::Fact,
            2_000,
        ),
        (
            "/test/thing-c",
            "switch.set.request@1",
            TelemetryKind::Request,
            3_000,
        ),
        (
            "/test/thing-c",
            "switch.set.request@1",
            TelemetryKind::Response,
            4_000,
        ),
        // A path and a schema carrying payload-shaped text, as another Thing's events would.
        (
            "/test/thing-a?payload=PLACEHOLDER-PAYLOAD-MARKER",
            "sensor.reading@1?body=PLACEHOLDER-BODY-MARKER",
            TelemetryKind::Fact,
            5_000,
        ),
    ] {
        collector.record(path, schema, kind, at_millis(millis));
        if !path.contains("payload=") {
            tracker.observe(path, &format!("thing-id-{path}"), schema, at_millis(millis));
        }
    }

    let snapshot = tracker.snapshot();
    let telemetry = collector.snapshot();
    let built = build_bundle(
        at("2026-01-01T00:02:00Z"),
        "totem-adapter-diagnostics",
        "0.1.0",
        &policy(),
        &system(),
        &telemetry,
        &snapshot,
    );
    let text = built.to_json().expect("the bundle serialises");
    let value: Value = serde_json::from_str(&text).expect("the bundle is JSON");

    // Exactly the expected top-level keys, no more.
    let top: BTreeSet<String> = value
        .as_object()
        .expect("the bundle is an object")
        .keys()
        .cloned()
        .collect();
    let expected: BTreeSet<String> = TOP_LEVEL_KEYS.iter().map(|k| (*k).to_string()).collect();
    assert_eq!(top, expected);

    // No key anywhere in the document is outside the allowlist, so there is no field that could
    // carry an event payload, file content or a host path.
    let mut keys = BTreeSet::new();
    collect_keys(&value, &mut keys);
    for key in &keys {
        assert!(
            ALLOWED_BUNDLE_KEYS.contains(&key.as_str()),
            "unexpected key {key:?} in the bundle"
        );
    }

    // Telemetry contributed counts only: none of the strings it saw reached the document.
    assert_eq!(telemetry.distinct_paths, 4);
    assert_eq!(telemetry.distinct_schemas, 3);
    assert!(!text.contains("PLACEHOLDER-PAYLOAD-MARKER"), "{text}");
    assert!(!text.contains("PLACEHOLDER-BODY-MARKER"), "{text}");
    assert!(!text.contains("payload"), "{text}");
    assert!(!text.contains("body"), "{text}");

    // No host file path: the only string values in the document are the neutral fixtures and the
    // timestamps, and every one of them is on the allowlist of values this test planted.
    for value in collect_strings(&value) {
        assert!(
            value == "/test/thing-a"
                || value == "/test/thing-b"
                || value == "/test/thing-c"
                || value.starts_with("thing-id-")
                || value == "sensor.reading@1"
                || value == "switch.set.request@1"
                || value == "totem-adapter-diagnostics"
                || value == "0.1.0"
                || value == "online"
                || value == "stale"
                || value == "offline"
                || looks_like_utc_timestamp(&value)
                || is_pattern_description(&value),
            "unexpected string {value:?} in the bundle"
        );
    }
}

#[test]
fn the_eviction_counter_is_exported_and_defaults_to_zero() {
    // RULES.md rule 4: a subject leaving the watchdog through eviction must stay observable.
    let mut health = system();
    health.evicted_subjects = 3;
    let built = build_bundle(
        at("2026-01-01T00:02:00Z"),
        "totem-adapter-diagnostics",
        "0.1.0",
        &policy(),
        &health,
        &bus(),
        &[],
    );
    let text = built.to_json().expect("the bundle serialises");
    let value: Value = serde_json::from_str(&text).expect("the bundle is JSON");
    assert_eq!(value["system"]["evicted_subjects"], json!(3));

    // A `system.health@1` payload produced before the counter existed still deserialises.
    let legacy = json!({
        "state": "online",
        "tracked_subjects": 1,
        "online": 1,
        "stale": 0,
        "offline": 0,
        "observed_events": 12,
        "uptime_ms": 3_600_000,
        "evaluated_at": "2026-01-01T00:00:00Z",
    });
    let parsed: SystemHealth =
        serde_json::from_value(legacy).expect("a payload without evicted_subjects parses");
    assert_eq!(parsed.evicted_subjects, 0);
    assert_eq!(parsed, system());
}

/// Every string value in `value`, at any depth, in document order.
fn collect_strings(value: &Value) -> Vec<String> {
    let mut out = Vec::new();
    push_strings(value, &mut out);
    out
}

/// Depth-first worker for [`collect_strings`].
fn push_strings(value: &Value, out: &mut Vec<String>) {
    match value {
        Value::Object(entries) => {
            for entry in entries.values() {
                push_strings(entry, out);
            }
        }
        Value::Array(items) => {
            for item in items {
                push_strings(item, out);
            }
        }
        Value::String(text) => out.push(text.clone()),
        _ => {}
    }
}

/// `true` when `value` has the shape of a serialized UTC timestamp (`YYYY-MM-DDTHH:MM:SSZ`).
fn looks_like_utc_timestamp(value: &str) -> bool {
    value.len() == 20
        && value.ends_with('Z')
        && value.as_bytes().get(10) == Some(&b'T')
        && value
            .bytes()
            .all(|byte| byte.is_ascii_digit() || matches!(byte, b'-' | b':' | b'T' | b'Z'))
}

/// `true` when `value` is one of the redactor's own pattern descriptions.
fn is_pattern_description(value: &str) -> bool {
    redaction_patterns().contains(&value)
}

// ---------------------------------------------------------------------------------------------
// 8. Size cap
// ---------------------------------------------------------------------------------------------

#[test]
fn to_json_with_limit_enforces_the_cap_exactly() {
    let built = bundle_with(&[subject("/test/thing-a")]);
    let text = built.to_json().expect("the bundle serialises");

    // Exactly at the limit is allowed.
    let exact = built
        .to_json_with_limit(text.len())
        .expect("a bundle exactly at the limit is allowed");
    assert_eq!(exact, text);

    // One byte over the limit is refused.
    let over = built
        .to_json_with_limit(text.len().saturating_sub(1))
        .expect_err("one byte short of the length must refuse");
    assert!(matches!(over, DiagnosticsError::BundleTooLarge(_)));
    assert_eq!(over.code(), "bundle_too_large");

    // A zero limit refuses too, and never returns a partial document.
    let zero = built
        .to_json_with_limit(0)
        .expect_err("a zero limit must refuse");
    assert!(matches!(zero, DiagnosticsError::BundleTooLarge(_)));

    // The unbounded entry point still returns a complete, parseable document.
    let parsed: DiagnosticsBundle = serde_json::from_str(&text).expect("the document is complete");
    assert_eq!(parsed, built);
}

#[test]
fn a_bundle_over_the_adapter_cap_is_refused() {
    let subjects: Vec<SubjectHealth> = (0..4_000)
        .map(|index| subject(&format!("/test/thing-{index:05}")))
        .collect();
    let large = bundle_with(&subjects);

    let refused = large
        .to_json_with_limit(MAX_BUNDLE_BYTES)
        .expect_err("a bundle over the adapter cap must be refused");
    assert!(matches!(refused, DiagnosticsError::BundleTooLarge(_)));
    assert_eq!(refused.code(), "bundle_too_large");

    // The small bundle is accepted under the same cap.
    let small = bundle_with(&[subject("/test/thing-a")]);
    let text = small
        .to_json_with_limit(MAX_BUNDLE_BYTES)
        .expect("a small bundle fits the adapter cap");
    assert!(text.len() <= MAX_BUNDLE_BYTES);
    assert!(!contains_secret_like(&text));
}

// ---------------------------------------------------------------------------------------------
// 9. Determinism and idempotence
// ---------------------------------------------------------------------------------------------

#[test]
fn two_bundles_from_identical_inputs_serialise_byte_identically() {
    let subjects = vec![subject("/test/thing-b"), subject("/test/thing-a")];
    let first = bundle_with(&subjects)
        .to_json()
        .expect("the first bundle serialises");
    let second = bundle_with(&subjects)
        .to_json()
        .expect("the second bundle serialises");
    assert_eq!(first, second);

    // The order of the input slice never changes the output.
    let mut reversed = subjects.clone();
    reversed.reverse();
    let third = bundle_with(&reversed)
        .to_json()
        .expect("the reordered bundle serialises");
    assert_eq!(first, third);
}

#[test]
fn redaction_is_idempotent() {
    for planted in planted_secrets() {
        let once = redact_text(&planted.text);
        assert_eq!(
            redact_text(&once),
            once,
            "{} is not idempotent",
            planted.label
        );
    }
    for sample in benign_corpus() {
        assert_eq!(redact_text(&redact_text(sample)), sample);
    }

    let value = json!({
        "password": "hunter2",
        "note": "Bearer aB3aB3aB3aB3aB3aB3",
        "host": "192.0.2.10",
        "rows": [ { "addr": "2001:db8::1" }, "sk-aB3aB3aB3aB3aB3aB3" ],
        "subject_path": "/test/thing-a",
    });
    let once = redact_value(&value);
    assert_eq!(redact_value(&once), once);
    assert_strings_clean(&once);
}

// ---------------------------------------------------------------------------------------------
// 10. Hostile input never panics and always ends clean
// ---------------------------------------------------------------------------------------------

#[test]
fn hostile_strings_never_panic_and_always_end_clean() {
    let mut corpus = hostile_strings();
    corpus.extend(hostile_random_strings());
    assert!(corpus.len() > 3_000, "the hostile corpus must be large");

    for text in &corpus {
        let scrubbed = redact_text(text);
        assert!(
            scrubbed.len() <= MAX_STRING_BYTES,
            "output of {} bytes for {text:?}",
            scrubbed.len()
        );
        assert!(
            !contains_secret_like(&scrubbed),
            "secret-like content survived: {text:?} -> {scrubbed:?}"
        );
        assert_eq!(
            redact_text(&scrubbed),
            scrubbed,
            "{text:?} is not idempotent"
        );
        // `redact_value` on a string is exactly `redact_text`; it must never panic either.
        assert_eq!(
            redact_value(&Value::String(text.clone())),
            Value::String(scrubbed.clone()),
            "{text:?}"
        );
    }
}

#[test]
fn hostile_values_never_panic_and_always_end_clean() {
    let wide_array = Value::Array(
        (0..10_000)
            .map(|index| Value::String(format!("row-{index} 192.0.2.{index}")))
            .collect(),
    );
    let mut wide_object = Map::new();
    for index in 0..10_000 {
        let key = if index % 2 == 0 {
            format!("token_{index}")
        } else {
            format!("field_{index}")
        };
        wide_object.insert(key, json!({ "value": fake_blob(48) }));
    }

    let values = vec![
        nested_array(500),
        nested_object(500),
        wide_array,
        Value::Object(wide_object),
        json!([{ "a": [{ "b": [{ "token": [1, 2, { "deep": "sk-aB3aB3aB3aB3aB3aB3" }] }] }] }]),
        Value::String("a".repeat(200_000)),
        Value::String("\u{0}".repeat(1_000)),
        json!({ "": "empty key", " ": "space key", "\u{0}": "control key" }),
    ];

    for value in &values {
        let redacted = redact_value(value);
        assert_strings_clean(&redacted);
        assert_eq!(redact_value(&redacted), redacted);
    }
}

/// Builds a timestamp `millis` milliseconds after the Unix epoch.
fn at_millis(millis: i64) -> DateTime<Utc> {
    DateTime::from_timestamp_millis(millis).expect("fixed timestamp is in range")
}
