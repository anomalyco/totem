//! Every integration that reaches a device or service reports whether it can, through the
//! shared connection-health mechanism (`adapter.health@1`, see `totem_adapter_sdk::health`),
//! so the hub can show it as not working, with the reason, while it keeps trying on its own.
//!
//! The table below names every `totem-adapter-*` crate. A new one fails this test until it is
//! placed, and each placement is checked against the crate's own source.

use std::path::{Path, PathBuf};

/// How an integration reports its connection.
#[derive(Debug, Clone, Copy)]
enum Reports {
    /// Its runner or a shared transport helper calls the runtime's helper
    /// (`connected`, `not_connected`, `device_connected`, `track`, `connection_report`).
    RuntimeHelper,
    /// It runs on the SDK's poll interpreter, which reports every poll.
    PollInterpreter,
    /// Its stream transport takes the interpreter's connection report.
    StreamTransport,
    /// It is a hand-built adapter that folds its own status into the shared tracker.
    SharedTracker,
    /// It publishes `adapter.health@1` itself from its broker connection.
    OwnHealthFact,
    /// It does not hold a connection of its own to a device or service; the reason says why.
    NoConnection(&'static str),
}

const TABLE: &[(&str, Reports)] = &[
    ("adaptive-lighting", Reports::NoConnection("it steers lights other integrations reach")),
    ("aladdin", Reports::PollInterpreter),
    ("alarm", Reports::NoConnection("it is built from sensors other integrations reach")),
    ("appletv", Reports::RuntimeHelper),
    ("backup", Reports::NoConnection("a hub part that writes backups")),
    ("bambu", Reports::RuntimeHelper),
    ("ble", Reports::RuntimeHelper),
    ("calendar", Reports::PollInterpreter),
    ("camera", Reports::RuntimeHelper),
    ("cast", Reports::RuntimeHelper),
    ("clock", Reports::NoConnection("a hub part that ticks")),
    ("config", Reports::NoConnection("a hub part that keeps the home layout")),
    ("diagnostics", Reports::NoConnection("a hub part that watches the others")),
    ("discovery", Reports::NoConnection("a hub part that listens for announcements")),
    ("energy", Reports::NoConnection("it adds up readings other integrations reach")),
    ("esphome", Reports::RuntimeHelper),
    ("ev", Reports::RuntimeHelper),
    ("federation", Reports::NoConnection("a link to another hub, which reports its own integrations")),
    ("flow", Reports::NoConnection("the routine engine")),
    ("frigate", Reports::RuntimeHelper),
    ("govee", Reports::RuntimeHelper),
    ("ha-bridge", Reports::SharedTracker),
    ("health", Reports::NoConnection("a hub part that checks batteries and quiet devices")),
    ("helpers", Reports::NoConnection("values defined for routines")),
    ("homekit", Reports::NoConnection("it serves Apple Home and is reached, it reaches nothing")),
    ("homekit-controller", Reports::RuntimeHelper),
    ("http", Reports::NoConnection("each polled address is its own device with its own availability")),
    ("hue", Reports::RuntimeHelper),
    ("hvac", Reports::RuntimeHelper),
    ("insteon", Reports::RuntimeHelper),
    ("irrigation", Reports::RuntimeHelper),
    ("lifx", Reports::RuntimeHelper),
    ("lutron", Reports::RuntimeHelper),
    ("matter", Reports::RuntimeHelper),
    ("media", Reports::StreamTransport),
    ("meross", Reports::RuntimeHelper),
    ("mqtt", Reports::OwnHealthFact),
    ("nest", Reports::RuntimeHelper),
    ("notify", Reports::NoConnection("it sends when asked, and a failed send answers that request")),
    ("powercalc", Reports::NoConnection("it estimates from devices other integrations reach")),
    ("presence", Reports::NoConnection("it is worked out from other integrations")),
    ("recorder", Reports::NoConnection("a hub part that keeps activity history")),
    ("room-presence", Reports::NoConnection("it is worked out from scanner readings on the hub")),
    ("scheduler", Reports::NoConnection("schedules made of your own times")),
    ("sdk", Reports::NoConnection("the kit integrations are built with")),
    ("setup", Reports::NoConnection("a hub part that guides pairing")),
    ("shelly", Reports::PollInterpreter),
    ("solar", Reports::RuntimeHelper),
    ("sonoff", Reports::RuntimeHelper),
    ("sonos", Reports::RuntimeHelper),
    ("state", Reports::NoConnection("a hub part that keeps state")),
    ("sun", Reports::NoConnection("it works sunrise and sunset out from your location")),
    ("tplink", Reports::RuntimeHelper),
    ("tuya", Reports::RuntimeHelper),
    ("tv", Reports::RuntimeHelper),
    ("unifi", Reports::RuntimeHelper),
    ("ups", Reports::RuntimeHelper),
    ("vacuum", Reports::RuntimeHelper),
    ("vault", Reports::NoConnection("a hub part that keeps secrets")),
    ("voice", Reports::NoConnection("speech services are reached per request, and a failure answers it")),
    ("weather", Reports::PollInterpreter),
    ("wiz", Reports::RuntimeHelper),
    ("wled", Reports::RuntimeHelper),
    ("zigbee", Reports::RuntimeHelper),
    ("zwave", Reports::RuntimeHelper),
];

fn crates_dir() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .expect("crates directory")
        .to_path_buf()
}

/// Every `.rs` file under `dir`, tests excluded (they live in `tests/`, not `src/`).
fn source_of(dir: &Path) -> String {
    let mut text = String::new();
    let mut stack = vec![dir.join("src")];
    while let Some(next) = stack.pop() {
        let Ok(entries) = std::fs::read_dir(&next) else {
            continue;
        };
        for entry in entries.flatten() {
            let path = entry.path();
            if path.is_dir() {
                stack.push(path);
            } else if path.extension().is_some_and(|ext| ext == "rs") {
                text.push_str(&std::fs::read_to_string(&path).unwrap_or_default());
                text.push('\n');
            }
        }
    }
    text
}

fn reports_through(source: &str, how: Reports) -> bool {
    match how {
        Reports::RuntimeHelper => [
            ".connected()",
            ".not_connected(",
            ".device_connected(",
            ".device_not_connected(",
            ".track(",
            ".connection_report()",
        ]
        .iter()
        .any(|call| source.contains(call)),
        Reports::PollInterpreter => source.contains("PollInterpreter"),
        Reports::StreamTransport => source.contains("fn report_connection("),
        Reports::SharedTracker => {
            source.contains("HealthTracker") && source.contains("publish_health_quietly")
        }
        Reports::OwnHealthFact => source.contains("adapter_health()") || source.contains("publish_health("),
        Reports::NoConnection(reason) => !reason.trim().is_empty(),
    }
}

#[test]
fn every_integration_is_placed_and_every_device_integration_reports_its_connection() {
    let mut on_disk: Vec<String> = std::fs::read_dir(crates_dir())
        .expect("read crates")
        .flatten()
        .filter_map(|entry| {
            entry
                .file_name()
                .to_str()
                .and_then(|name| name.strip_prefix("totem-adapter-"))
                .map(str::to_string)
        })
        .collect();
    on_disk.sort();
    let mut listed: Vec<String> = TABLE.iter().map(|(name, _)| name.to_string()).collect();
    listed.sort();
    assert_eq!(on_disk, listed, "place every integration crate in the table");

    let mut missing = Vec::new();
    for (name, how) in TABLE {
        let source = source_of(&crates_dir().join(format!("totem-adapter-{name}")));
        if !reports_through(&source, *how) {
            missing.push(format!("{name}: {how:?}"));
        }
    }
    assert!(missing.is_empty(), "these do not report as the table says: {missing:?}");
}

#[test]
fn the_named_integrations_that_kept_looping_quietly_now_report() {
    for name in ["wled", "tplink", "sonos"] {
        let (_, how) = TABLE.iter().find(|(n, _)| *n == name).expect("listed");
        assert!(matches!(how, Reports::RuntimeHelper), "{name}");
    }
}

/// The integration id a `totem-adapter-*` crate is added under.
fn integration_id(crate_name: &str) -> String {
    crate_name.replace('-', "_")
}

/// Every integration that reaches a device or a service has its own time to answer first, after
/// which the hub shows it as not answering instead of working; none is left out, and nothing
/// that reaches nothing is given one.
#[test]
fn every_device_integration_reads_as_not_answering_within_its_own_time() {
    use totem_daemon::integrations::{first_answer_within, integration_health, INTEGRATION_IDS};
    use totem_daemon::integrations::IntegrationState;
    let mut left_out = Vec::new();
    for (name, how) in TABLE {
        let id = integration_id(name);
        let reaches = !matches!(how, Reports::NoConnection(_));
        let added = INTEGRATION_IDS.contains(&id.as_str());
        match (reaches, added, first_answer_within(&id)) {
            (true, true, Some(within)) => {
                let (state, _, _) = integration_health(&id, &[], 1, std::time::Duration::ZERO);
                assert_eq!(state, IntegrationState::Starting, "{id} reads as working before anything answered");
                let (state, message, _) = integration_health(&id, &[], 1, within);
                assert_eq!(state, IntegrationState::Retrying, "{id}: {message:?}");
            }
            (true, true, None) => left_out.push(id),
            (false, _, Some(_)) => panic!("{id} reaches nothing, yet it is given a time to answer"),
            _ => {}
        }
    }
    assert!(left_out.is_empty(), "these never read as not answering: {left_out:?}");
}
