//! Read-only details for one named device, routine or scene.

use std::io::Write;

use serde_json::{json, Value};
use wrath_protocol::{Device, DeviceStatisticsRequest, DeviceStatisticsResponse};
use wrath_routines::format::TempUnit;
use wrath_routines::payload::{compact_json, summarize_payload, NO_DATA};

use super::{condition_words, device_summary, display_name, io, pick_device, print, unavailable, Done, Hub};
use crate::cli::HistoryArgs;
use crate::format::{sanitize_terminal, write_json};
use crate::home::{find, text};

pub async fn history<W: Write>(hub: &Hub, args: &HistoryArgs, out: &mut W) -> Done {
    let devices = hub.devices().await?;
    let query = args.device.join(" ");
    let device = pick_device(find::find_device(&devices, &query), &query, "history")?;
    let request = DeviceStatisticsRequest {
        device_id: Some(device.id),
        path: None,
        bucket: args.bucket,
        from: args.from,
        to: args.to,
        metric: args.metric.clone(),
    };
    let response = hub
        .client
        .device_statistics(&request)
        .await
        .map_err(|e| hub.problem(&e))?;
    if hub.json {
        return write_json(out, &response).map_err(io);
    }
    print(out, &history_table(&response))
}

fn history_table(response: &DeviceStatisticsResponse) -> String {
    let mut out = String::new();
    for series in response.series.iter().filter(|s| !s.buckets.is_empty()) {
        if !out.is_empty() {
            out.push('\n');
        }
        out.push_str(&sanitize_terminal(&format!(
            "{} ({})",
            series.metric, series.schema_name
        )));
        out.push('\n');
        let mut headers = vec!["Bucket (UTC)", "Min", "Max", "Mean"];
        let counter = series.buckets.iter().any(|b| b.delta.is_some());
        if counter {
            headers.push("Delta");
        }
        let rows = series
            .buckets
            .iter()
            .map(|b| {
                let mut row = vec![
                    b.start.format("%Y-%m-%d %H:%M").to_string(),
                    b.min.to_string(),
                    b.max.to_string(),
                    b.mean.to_string(),
                ];
                if counter {
                    row.push(b.delta.map(|v| v.to_string()).unwrap_or_default());
                }
                row
            })
            .collect::<Vec<_>>();
        out.push_str(&text::table(&headers, &rows));
    }
    if out.is_empty() {
        out.push_str("No recorded readings in this window.\n");
    }
    if response.truncated {
        out.push_str("Some older buckets were omitted. Choose a shorter window to see them.\n");
    }
    out
}

pub(super) fn device_card(device: &Device, availability: String, unit: TempUnit) -> String {
    let capabilities = device.capabilities.iter().map(|s| s.as_str()).collect::<Vec<_>>();
    text::pairs(&[
        ("Device", device.name.clone()),
        ("Room", crate::rooms::room_label(device)),
        ("Kind", json!(device.kind).as_str().unwrap_or("other").to_owned()),
        ("Path", device.path.to_string()),
        ("Availability", availability),
        (
            "Reading",
            if unavailable(device) && !device.state.is_empty() {
                let facts = compact_json(&Value::Object(device.state.clone()));
                format!("{} (last reported: {facts})", device_summary(device, unit))
            } else {
                device_summary(device, unit)
            },
        ),
        (
            "Capabilities",
            if capabilities.is_empty() {
                "None".to_owned()
            } else {
                capabilities.join(", ")
            },
        ),
        (
            "Integration",
            if device.integration.is_empty() {
                "Unknown".to_owned()
            } else {
                device.integration.clone()
            },
        ),
    ])
}

fn target_label(devices: &[Device], path: &str) -> String {
    devices
        .iter()
        .find(|d| d.path.as_str() == path)
        .map(find::label)
        .unwrap_or_else(|| path.to_owned())
}

fn setting(schema: &str, payload: &Value, unit: TempUnit) -> String {
    let words = summarize_payload(schema, payload, unit);
    if words == NO_DATA {
        format!("{schema}: {}", compact_json(payload))
    } else {
        words
    }
}

pub(super) fn scene_card(scene: &Value, devices: &[Device], unit: TempUnit) -> String {
    let name = display_name(scene);
    if scene["source"] == "integration" {
        return text::pairs(&[
            ("Scene", name),
            ("Source", "Integration".into()),
            (
                "Room",
                scene["room"].as_str().unwrap_or(crate::rooms::NO_ROOM).to_owned(),
            ),
        ]);
    }
    let mut out = text::pairs(&[("Scene", name), ("Source", "Saved".into())]);
    let rows = scene["entries"]
        .as_array()
        .into_iter()
        .flatten()
        .map(|entry| {
            let path = entry["target_path"].as_str().unwrap_or_default();
            let schema = entry["schema"].as_str().unwrap_or_default();
            vec![
                target_label(devices, path),
                setting(schema, &entry["payload"], unit),
            ]
        })
        .collect::<Vec<_>>();
    out.push('\n');
    if rows.is_empty() {
        out.push_str("No saved settings.\n");
    } else {
        out.push_str(&text::table(&["Device", "Setting"], &rows));
    }
    out
}

pub(super) fn routine_card(flow: &Value, devices: &[Device], unit: TempUnit) -> String {
    let conditions = flow["conditions"]
        .as_array()
        .into_iter()
        .flatten()
        .map(|c| condition_words(c, devices, unit))
        .collect::<Vec<_>>();
    let (trigger, actions) = if let Some(spec) = wrath_routines::wire::read(flow) {
        let actions = spec
            .actions()
            .into_iter()
            .map(|mut action| {
                if let Some(path) = action.target_path.as_deref().filter(|p| p.starts_with('/')) {
                    action.target = target_label(devices, path);
                }
                action.summary_in(unit)
            })
            .collect::<Vec<_>>();
        (spec.trigger_summary_in(unit), actions)
    } else {
        // Custom flows need not fit the routine editor's vocabulary.
        let filter = &flow["trigger_route"]["filter"];
        let source = filter["target"]["value"].as_str().unwrap_or("Any device");
        let event = filter["schema"]["value"].as_str().unwrap_or("Any event");
        let actions = flow["emit_actions"]
            .as_array()
            .into_iter()
            .flatten()
            .map(|action| {
                let target = action["target_path"].as_str().unwrap_or_default();
                let schema = action["schema"].as_str().unwrap_or_default();
                let words = setting(schema, &action["payload_override"], unit);
                format!("{}: {words}", target_label(devices, target))
            })
            .collect();
        (format!("{}: {event}", target_label(devices, source)), actions)
    };
    let mut lines = vec![
        ("Routine", display_name(flow)),
        (
            "Enabled",
            if flow["enabled"] == true { "Yes" } else { "No" }.into(),
        ),
        (
            "Last run",
            flow["last_run"]["summary"]
                .as_str()
                .unwrap_or("No run recorded")
                .to_owned(),
        ),
        ("Trigger", trigger),
        (
            "Conditions",
            if conditions.is_empty() {
                "None".into()
            } else {
                conditions.join(" and ")
            },
        ),
    ];
    if actions.is_empty() {
        lines.push(("Actions", "See --json for custom steps".into()));
    }
    for (i, action) in actions.into_iter().enumerate() {
        lines.push((if i == 0 { "Actions" } else { "" }, action));
    }
    text::pairs(&lines)
}
