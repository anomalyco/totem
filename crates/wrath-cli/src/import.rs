//! Read Home Assistant directly, without discovering a Wrath hub.

use std::io::{ErrorKind, Write};
use std::path::Path;

use wrath_adapter_ha_bridge::{
    read_local_snapshot, BridgeError, HaMigrationReport, SecretToken, WrathSupport,
};

use crate::everyday::print;
use crate::format::write_json;
use crate::home::text::table;
use crate::problem::{Exit, Problem};

fn address_error() -> Problem {
    Problem::usage(
        "ha_url",
        "Give a local Home Assistant address with --url, such as http://192.168.1.20:8123.",
    )
}

fn websocket_url(url: &str) -> Result<String, Problem> {
    let (scheme, rest) = url.split_once("://").ok_or_else(address_error)?;
    let scheme = match scheme {
        "http" | "ws" => "ws",
        "https" | "wss" => "wss",
        _ => return Err(address_error()),
    };
    let base = rest.trim_end_matches('/');
    let host = base.strip_suffix("/api/websocket").unwrap_or(base);
    if host.is_empty() || host.contains(['/', '?', '#', '@']) || host.contains(char::is_whitespace)
    {
        return Err(address_error());
    }
    Ok(format!("{scheme}://{host}/api/websocket"))
}

// Never echo transport errors, authentication messages or other server-provided diagnostics.
fn connection_error(err: BridgeError) -> Problem {
    match err {
        BridgeError::Config(_) => address_error(),
        BridgeError::AuthRejected(_) => Problem::new(
            Exit::NotAllowed,
            "ha_auth",
            "Home Assistant rejected the token. Check WRATH_HA_TOKEN.",
        ),
        BridgeError::Transport(_) | BridgeError::Disconnected(_) => Problem::new(
            Exit::Unreachable,
            "ha_connection",
            "Couldn't reach Home Assistant. Check --url.",
        ),
        _ => Problem::failed("ha_snapshot", "Couldn't read the Home Assistant inventory."),
    }
}

pub(crate) async fn run(
    url: Option<&str>,
    token: Option<String>,
    dest: Option<&Path>,
    force: bool,
    json: bool,
    out: &mut impl Write,
) -> Result<(), Problem> {
    let url = websocket_url(url.ok_or_else(address_error)?)?;
    let token = token
        .or_else(|| std::env::var("WRATH_HA_TOKEN").ok())
        .filter(|value| !value.trim().is_empty())
        .ok_or_else(|| {
            Problem::usage(
                "ha_token",
                "Set WRATH_HA_TOKEN or pass a Home Assistant token with --token.",
            )
        })?;
    let snapshot = read_local_snapshot(&url, SecretToken::from_token("ha-import", &token))
        .await
        .map_err(connection_error)?;
    let report =
        HaMigrationReport::plan(snapshot).map_err(|msg| Problem::failed("ha_snapshot", msg))?;

    // A server could reflect the credential in a display name, identifier or platform.
    if report.rooms.iter().any(|r| {
        r.name.contains(&token) || r.room_id.as_deref().is_some_and(|id| id.contains(&token))
    }) || report.platforms.iter().any(|p| p.platform.contains(&token))
        || report
            .checklist
            .iter()
            .any(|i| i.entity_id.contains(&token) || i.friendly_name.contains(&token))
    {
        return Err(Problem::failed(
            "ha_snapshot",
            "Home Assistant returned a token in the inventory.",
        ));
    }
    if let Some(dest) = dest {
        crate::write_export_atomic(dest, report.rooms_toml.as_bytes(), force).map_err(|err| {
            if err.kind() == ErrorKind::AlreadyExists && !force {
                Problem::failed(
                    "rooms_exist",
                    "The file already exists. Use --force to replace it.",
                )
            } else {
                Problem::failed("rooms_write", format!("Couldn't save rooms.toml: {err}."))
            }
        })?;
    }
    if json {
        return write_json(out, &report).map_err(|e| {
            Problem::failed("output_failed", format!("Couldn't write the output: {e}."))
        });
    }
    print(out, &render(&report))
}

fn render(report: &HaMigrationReport) -> String {
    let mut text = format!(
        "Home Assistant migration preview (read only)\n{} entities\n\nRooms\n",
        report.entity_count
    );
    let mut rooms: Vec<_> = report
        .rooms
        .iter()
        .map(|room| {
            vec![
                room.name.clone(),
                room.entity_count.to_string(),
                room.room_id
                    .clone()
                    .unwrap_or_else(|| "Skipped: check name or room limit".into()),
            ]
        })
        .collect();
    rooms.push(vec![
        "No room".into(),
        report.unassigned_count.to_string(),
        String::new(),
    ]);
    text.push_str(&table(&["Area", "Entities", "Wrath room ID"], &rooms));

    text.push_str("\nNative Wrath coverage and plugins by HA platform\n");
    text.push_str("Check model support before moving devices.\n");
    let mut covered = Vec::new();
    let mut bridge = Vec::new();
    for p in &report.platforms {
        let mut row = vec![
            p.platform.clone(),
            p.entity_count.to_string(),
            p.integration_id.into(),
        ];
        let label = match p.wrath_support {
            WrathSupport::Native => "Native",
            WrathSupport::Plugin => "Plugin",
            WrathSupport::BridgeOnly => {
                bridge.push(row);
                continue;
            }
        };
        row.push(label.into());
        covered.push(row);
    }
    if covered.is_empty() {
        text.push_str("None\n");
    } else {
        text.push_str(&table(
            &["Platform", "Entities", "Wrath ID", "Support"],
            &covered,
        ));
    }
    text.push_str("\nPlatforms to check with HA Bridge\n");
    if bridge.is_empty() {
        text.push_str("None\n");
    } else {
        text.push_str(&table(&["Platform", "Entities", "Wrath ID"], &bridge));
    }
    text.push_str("\nRecreate these automations, scenes and scripts by hand\n");
    let checklist: Vec<_> = report
        .checklist
        .iter()
        .map(|item| {
            let status = match item.enabled {
                Some(true) => "Enabled",
                Some(false) => "Disabled",
                None => "Unknown",
            };
            vec![
                format!("[ ] {}", item.friendly_name),
                item.entity_id.clone(),
                status.into(),
            ]
        })
        .collect();
    if checklist.is_empty() {
        text.push_str("None\n");
    } else {
        text.push_str(&table(&["Name", "HA entity", "Status"], &checklist));
    }
    text.push_str("\nStarter rooms.toml (assign devices after pairing)\n");
    text.push_str(&report.rooms_toml);
    text
}
