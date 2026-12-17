//! The everyday commands: status, devices, rooms, control, alarm, routines, scenes,
//! approvals, integrations and live activity.
//!
//! Each command talks to the hub through [`WrathClient`], turns the answer into the home's
//! words with the pure helpers in [`crate::home`], and returns a [`Problem`] (a sentence with
//! a next step and an exit code) when something goes wrong.

mod inspect;

pub use inspect::history;

use std::collections::BTreeMap;
use std::io::Write;

use chrono::{DateTime, Local, Utc};
use serde_json::{json, Value};
use wrath_client::{ClientError, SseMessage, WrathClient};
use wrath_core::compute_request_payload_hash;
use wrath_core::safety::HazardClass;
use wrath_protocol::answer::{device_answer_words, effective_kind, Refusal, RefusalWords, SlowChange};
use wrath_protocol::deadlines;
use wrath_routines::format::{temp, temp_number, TempUnit};
use wrath_protocol::{
    Device, DeviceKind, EventKind, EventStreamQuery, GrantAskPayload, IntegrationStatus, Path,
    PendingApproval, PrincipalId, RejectionReason, RequestResponse, SchemaName, StreamControl,
    SubmitRequestBody,
};

use crate::cli::{
    ApprovalsCommand, ArmArgs, CliArmMode, DeviceArgs, DevicesArgs, HomeWatchArgs,
    OptionalDeviceArgs, RoutinesCommand, ScenesCommand, SetArgs,
};
use crate::connect::Connection;
use crate::format::{sanitize_terminal, write_json, write_ndjson};
use crate::home::control::{self, Action, ArmMode, Planned, Setting};
use crate::home::find::{self, Found};
use crate::home::text;
use crate::problem::{self, Exit, Problem};

/// Where routines and scenes are managed.
const ROUTINES_PATH: &str = "/adapters/flow";
pub(crate) const ROUTINE_LIST: &str = "flow.list.request@1";
pub(crate) const SCENE_LIST: &str = "scene.list.request@1";
const SCENE_ACTIVATE: &str = "scene.activate.request@1";
const SCENE_RENAME: &str = "scene.rename.request@1";
const SCENE_REMOVE: &str = "scene.remove.request@1";
const SCENE_CAPTURE: &str = "scene.capture.request@1";
const ROUTINE_RUN: &str = "flow.run.request@1";

/// A command's connection to the hub.
pub struct Hub {
    pub client: WrathClient,
    pub conn: Connection,
    pub json: bool,
    pub unit: TempUnit,
}

type Done = Result<(), Problem>;

impl Hub {
    pub(crate) fn problem(&self, err: &ClientError) -> Problem {
        problem::from_client(err, &self.conn.url, self.conn.problem.as_deref())
    }

    pub(crate) async fn devices(&self) -> Result<Vec<Device>, Problem> {
        self.client
            .list_devices()
            .await
            .map(|r| r.devices)
            .map_err(|e| self.problem(&e))
    }

    /// Read names and confirmation rules from the same hub snapshot.
    async fn inventory(&self) -> Result<(Vec<Device>, BTreeMap<uuid::Uuid, HazardClass>), Problem> {
        let list = self.client.device_policies().await.map_err(|e| self.problem(&e))?;
        Ok((list.devices, list.policies.into_iter().map(|p| (p.id, p.hazard)).collect()))
    }
}

fn io(err: std::io::Error) -> Problem {
    Problem::failed("output_failed", format!("Couldn't write the output: {err}."))
}

pub(crate) fn print<W: Write>(out: &mut W, text: &str) -> Done {
    out.write_all(text.as_bytes()).map_err(io)
}

pub(crate) fn json_out<W: Write>(out: &mut W, value: &Value) -> Done {
    write_json(out, value).map_err(io)
}

fn now_ms() -> i64 {
    Utc::now().timestamp_millis()
}

fn quoted_list(labels: &[String]) -> String {
    labels.join(", ")
}

/// Resolves the device a person named, or explains which ones they might mean.
fn pick_device<'a>(found: Found<'a, Device>, query: &str, verb: &str) -> Result<&'a Device, Problem> {
    if find::normalize(query).is_empty() {
        return Err(crate::rooms::empty_name("device", "Kitchen/Lamp"));
    }
    match found {
        Found::One(device) => Ok(device),
        Found::Many(list) => {
            let labels: Vec<String> = find::telling_labels(&list);
            // Devices with the same name in the same place can only be told apart by path.
            let same_name_and_place = list
                .iter()
                .all(|device| device.name == list[0].name && device.room == list[0].room);
            let message = if labels.iter().all(|label| label.starts_with('/')) && !same_name_and_place {
                // Told apart only by path, yet not the same name in the same place (a name with
                // a slash, like the label of a device in a room): each is told as it is.
                let each: Vec<String> = list
                    .iter()
                    .map(|device| {
                        let place = device.room.as_deref().map_or_else(|| "no room".to_owned(), str::to_owned);
                        format!("{} in {place} ({})", device.name, device.path)
                    })
                    .collect();
                format!(
                    "\"{query}\" could be {}: {}. Say which one by its path, for example: wrath {verb} \"{}\". \
                     To tell them apart for good, give one another name with `wrath devices rename`.",
                    text::count(list.len(), "device", "devices"),
                    each.join(", "),
                    labels[0]
                )
            } else if labels.iter().all(|label| label.starts_with('/')) {
                let place = match list[0].room.as_deref() {
                    Some(room) => format!("in {room}"),
                    None => "in no room".to_owned(),
                };
                format!(
                    "\"{query}\" could be {} devices called {}, all {place}: {}. Say which one by its path, \
                     for example: wrath {verb} \"{}\". To tell them apart for good, give one another name \
                     with `wrath devices rename` or move it with `wrath devices move`.",
                    labels.len(),
                    list[0].name,
                    quoted_list(&labels),
                    labels[0]
                )
            } else {
                format!(
                    "\"{query}\" could be {}. Say which one, for example: wrath {verb} \"{}\"",
                    quoted_list(&labels),
                    labels[0]
                )
            };
            Err(Problem::usage("ambiguous_device", message))
        }
        Found::None(close) => {
            let hint = match close.first() {
                Some(device) => format!(" Did you mean {}?", find::label(device)),
                None => String::new(),
            };
            Err(Problem::not_found(
                "unknown_device",
                format!(
                    "No device is called \"{query}\".{hint} Run `wrath devices` to see them all."
                ),
            ))
        }
    }
}

// ---------------------------------------------------------------------------------------
// status, devices, rooms, integrations
// ---------------------------------------------------------------------------------------

/// The status's devices line: how many devices, in how many rooms that have one, and how
/// many are in no room ("4 devices: 3 in 2 rooms, 1 in no room").
fn devices_line(devices: &[Device]) -> String {
    if devices.is_empty() {
        return "No devices yet".to_owned();
    }
    let all = text::count(devices.len(), "device", "devices");
    let rooms: std::collections::BTreeSet<&str> = devices.iter().filter_map(|d| d.room.as_deref()).collect();
    let in_none = devices.iter().filter(|d| d.room.is_none()).count();
    match (rooms.len(), in_none) {
        (0, _) => format!("{all}, none in a room"),
        (placed, 0) => format!("{all} in {}", text::count(placed, "room", "rooms")),
        (placed, none) => format!(
            "{all}: {} in {}, {none} in no room",
            devices.len() - none,
            text::count(placed, "room", "rooms")
        ),
    }
}

fn unavailable_words(device: &Device) -> &'static str {
    match device.summary.as_str() {
        "No data" if device.not_answering_since_ms.is_none() => "No data",
        "Offline" if device.not_answering_since_ms.is_none() => "Offline",
        _ => "Not answering",
    }
}

fn unavailable(device: &Device) -> bool {
    !device.available || device.not_answering_since_ms.is_some()
}

pub async fn status<W: Write>(hub: &Hub, out: &mut W) -> Done {
    let info = hub.client.hub().await.map_err(|e| hub.problem(&e))?;
    let answer = hub
        .client
        .list_integrations()
        .await
        .map_err(|e| hub.problem(&e))?;
    let (integrations, integrations_hidden) = (answer.integrations, answer.hidden);
    let devices = hub.devices().await?;
    let approvals = hub
        .client
        .list_approvals()
        .await
        .map_err(|e| hub.problem(&e))?
        .approvals;

    let total = integrations.len();
    let failed = integrations.iter().filter(|i| text::is_problem(i)).count();
    let running = integrations
        .iter()
        .filter(|i| i.state == wrath_protocol::IntegrationState::Running)
        .count();
    let rooms_answer = hub
        .client
        .list_rooms()
        .await
        .map_err(|e| hub.problem(&e))?;
    let rooms = rooms_answer.rooms;
    // The hub's files: rooms not loaded, a file it cannot use, kept copies of hand edits.
    let file_notes: Vec<String> = rooms_answer
        .not_loaded
        .into_iter()
        .chain(rooms_answer.notes)
        .collect();
    let problems: Vec<&IntegrationStatus> = integrations.iter().filter(|i| text::is_problem(i)).collect();
    let degraded = !problems.is_empty() || !file_notes.is_empty();
    let zone = crate::home_time::fetch(&hub.client).await;
    let offline: Vec<_> = devices.iter().filter(|d| unavailable(d) && unavailable_words(d) != "No data").map(find::label).collect();
    let energy = devices.iter()
        .find(|d| d.capabilities.iter().any(|s| s.family() == "energy.summary"))
        .or_else(|| devices.iter().find(|d| d.name.eq_ignore_ascii_case("Energy")))
        .map(|d| if unavailable(d) { unavailable_words(d).to_owned() } else { device_summary(d, hub.unit) });

    if hub.json {
        return json_out(
            out,
            &json!({
                "hub": {
                    "name": info.name,
                    "version": info.version,
                    "hub_id": info.hub_id,
                    "address": hub.conn.url,
                },
                "status": if degraded { "degraded" } else { "ok" },
                "integrations": { "total": total, "running": running, "failed": failed, "hidden": integrations_hidden },
                "devices": devices.len(),
                "not_answering": offline,
                "energy": energy,
                "rooms": rooms.len(),
                "rooms_with_devices": devices.iter().filter_map(|d| d.room.as_deref()).collect::<std::collections::BTreeSet<_>>().len(),
                "devices_in_no_room": devices.iter().filter(|d| d.room.is_none()).count(),
                "approvals": approvals.len(),
                "time_zone": zone.as_ref().map(|zone| json!({ "name": zone.name, "offset_minutes": zone.offset_minutes })),
                "files": file_notes,
                "problems": problems.iter().map(|p| json!({
                    "integration": p.id,
                    "name": p.name,
                    "state": p.state,
                    "message": p.message,
                    "retry_at_ms": p.retry_at_ms,
                })).collect::<Vec<_>>(),
            }),
        );
    }

    let now = now_ms();
    let mut lines = vec![
        ("Hub", format!("{} {} at {}", info.name, info.version, hub.conn.url)),
        (
            "Status",
            if degraded {
                "Running, something needs attention".to_owned()
            } else {
                "Running".to_owned()
            },
        ),
        (
            "Integrations",
            if integrations_hidden {
                text::INTEGRATIONS_HIDDEN.to_owned()
            } else {
                text::integration_counts(running, failed, total)
            },
        ),
        ("Devices", devices_line(&devices)),
        (
            "Time zone",
            zone.as_ref().map_or_else(|| "Not reported by this hub".to_owned(), crate::home_time::HomeTime::words),
        ),
        (
            "Approvals",
            if approvals.is_empty() {
                "Nothing waiting".to_owned()
            } else {
                format!("{} waiting: run `wrath approvals`", approvals.len())
            },
        ),
    ];
    if !offline.is_empty() {
        let shown = offline.len().min(5);
        let mut names = offline[..shown].join(", ");
        if offline.len() > shown {
            names.push_str(&format!(" +{} more", offline.len() - shown));
        }
        lines.push(("Not answering", names));
    }
    if let Some(summary) = energy {
        lines.push(("Energy", summary));
    }
    for p in &problems {
        let detail = text::integration_detail(p, now);
        let state = text::integration_state(p.state);
        let line = if detail.is_empty() {
            format!("{}: {state}", p.name)
        } else {
            format!("{}: {detail}", p.name)
        };
        lines.push(("Problem", line));
    }
    for note in &file_notes {
        lines.push(("Files", note.clone()));
    }
    print(out, &text::pairs(&lines))
}

/// What `wrath devices` says when it lists nothing: for a room, that the room is empty; for the
/// whole home, how to add the first devices.
fn no_devices_message(room: Option<&str>) -> String {
    match room {
        Some(room) => format!("No devices in {room}.\n"),
        None => "No devices yet. Add an integration in the app under Settings > Integrations, then \
                 run `wrath integrations` to check it is working.\n"
            .to_owned(),
    }
}

fn device_summary(device: &Device, unit: TempUnit) -> String {
    wrath_protocol::readings::display_summary(device, |c| {
        format!("{} {}", temp_number(c, unit), unit.suffix())
    })
}

pub async fn devices<W: Write>(hub: &Hub, args: &DevicesArgs, out: &mut W) -> Done {
    let (mut devices, hazards) = if hub.json {
        hub.inventory().await?
    } else {
        (hub.devices().await?, BTreeMap::new())
    };
    let mut room_name: Option<String> = None;
    if let Some(room) = &args.room {
        if find::normalize(room) == find::normalize(crate::rooms::NO_ROOM) {
            if !devices.is_empty() && devices.iter().all(|d| d.room.is_some()) && !hub.json {
                return print(out, "Every device is in a room.\n");
            }
            devices.retain(|d| d.room.is_none());
        } else {
            let rooms = hub
                .client
                .list_rooms()
                .await
                .map_err(|e| hub.problem(&e))?
                .rooms;
            let chosen = crate::rooms::pick_room(&rooms, room)?;
            room_name = Some(chosen.name.clone());
            let chosen = chosen.id.clone();
            devices.retain(|d| d.room_id.as_deref() == Some(chosen.as_str()));
        }
    }
    let needle = args.matching.as_ref().map(|s| s.to_lowercase());
    devices.retain(|d| {
        (!args.unavailable || unavailable(d))
            && args.kind.is_none_or(|kind| kind == d.kind)
            && needle.as_ref().is_none_or(|query| {
                [d.name.as_str(), d.room.as_deref().unwrap_or_default(), d.path.as_str()]
                    .iter().any(|field| field.to_lowercase().contains(query))
            })
    });
    let detail = if let Some(crate::cli::DevicesCommand::Show { device }) = &args.command {
        let query = device.join(" ");
        Some(pick_device(find::find_device(&devices, &query), &query, "devices show")?)
    } else {
        None
    };
    if hub.json {
        #[derive(serde::Serialize)]
        struct ListedDevice<'a> {
            #[serde(flatten)]
            device: &'a Device,
            requires_confirmation: bool,
        }
        let listed = |device| ListedDevice {
            device,
            requires_confirmation: needs_confirmation(device, hazards.get(&device.id)),
        };
        if let Some(device) = detail {
            return write_json(out, &listed(device)).map_err(io);
        }
        let rows: Vec<_> = devices.iter().map(listed).collect();
        return json_out(out, &json!({ "devices": rows }));
    }
    if devices.is_empty() {
        if args.unavailable || args.kind.is_some() || needle.is_some() {
            return print(out, "No devices match these filters.\n");
        }
        return print(out, &no_devices_message(room_name.as_deref()));
    }
    // Since when a device has not answered is told by the home's clock.
    let shown = detail.map_or(devices.as_slice(), std::slice::from_ref);
    let home = match shown.iter().any(|d| d.not_answering_since_ms.is_some()) {
        true => crate::home_time::fetch(&hub.client).await,
        false => None,
    };
    let now = Utc::now();
    let availability = |d: &Device| match d.not_answering_since_ms.and_then(DateTime::from_timestamp_millis) {
        Some(since) => format!("Not answering since {}", since_words(since, now, home.as_ref())),
        None if unavailable(d) => unavailable_words(d).to_owned(),
        None => "Available".to_owned(),
    };
    if let Some(d) = detail {
        return print(out, &inspect::device_card(d, availability(d), hub.unit));
    }
    let rows = devices.iter().map(|d| {
        let state = if unavailable(d) { availability(d) } else { device_summary(d, hub.unit) };
        vec![crate::rooms::room_label(d), d.name.clone(), state]
    }).collect::<Vec<_>>();
    print(out, &text::table(&["Room", "Device", "State"], &rows))
}

pub async fn rooms<W: Write>(hub: &Hub, out: &mut W) -> Done {
    let answer = hub
        .client
        .list_rooms()
        .await
        .map_err(|e| hub.problem(&e))?;
    let rooms = answer.rooms;
    if hub.json {
        return json_out(out, &json!({ "rooms": rooms, "not_loaded": answer.not_loaded }));
    }
    let in_none = hub.devices().await?.iter().filter(|d| d.room.is_none()).count();
    if let Some(why) = &answer.not_loaded {
        let devices = text::count(in_none, "device is", "devices are");
        return print(out, &format!("{why}\n{devices} in no room until then.\n"));
    }
    if rooms.is_empty() {
        let line = if in_none == 0 {
            "No rooms yet. Add one with `wrath rooms add Kitchen`.\n".to_owned()
        } else {
            format!(
                "No rooms yet: {} in no room. Add one with `wrath rooms add Kitchen`, then move devices into it with `wrath devices move`.\n",
                text::count(in_none, "device is", "devices are")
            )
        };
        return print(out, &line);
    }
    let mut rows: Vec<Vec<String>> = rooms
        .iter()
        .map(|r| vec![r.name.clone(), r.device_count.to_string()])
        .collect();
    if in_none > 0 {
        rows.push(vec![crate::rooms::NO_ROOM.to_owned(), in_none.to_string()]);
    }
    print(out, &text::table(&["Room", "Devices"], &rows))
}

pub async fn integrations<W: Write>(hub: &Hub, out: &mut W) -> Done {
    let answer = hub
        .client
        .list_integrations()
        .await
        .map_err(|e| hub.problem(&e))?;
    let (list, hidden) = (answer.integrations, answer.hidden);
    if hub.json {
        return json_out(out, &json!({ "integrations": list }));
    }
    if list.is_empty() && hidden {
        return Err(Problem::new(
            Exit::NotAllowed,
            "not_allowed",
            "This access token is not allowed to see the hub's integrations. Ask the hub's owner for access.",
        ));
    }
    if list.is_empty() {
        return print(
            out,
            "No integrations are set up yet. Turn one on in the hub's configuration; \
             `wrathd check` lists what will start.\n",
        );
    }
    let now = now_ms();
    let rows: Vec<Vec<String>> = list
        .iter()
        .map(|i| {
            vec![
                i.name.clone(),
                text::integration_state(i.state).to_owned(),
                text::integration_detail(i, now),
            ]
        })
        .collect();
    print(out, &text::table(&["Integration", "State", "Detail"], &rows))
}

// ---------------------------------------------------------------------------------------
// Control
// ---------------------------------------------------------------------------------------

/// What happened to a request that may have needed approval.
struct Sent {
    reply: Result<RequestResponse, ClientError>,
    approval: Option<GrantAskPayload>,
}

/// Send the request and print approval instructions to stderr while waiting for its answer.
async fn send_watching_approval<E: Write>(hub: &Hub, body: SubmitRequestBody, doing: &str, err: &mut E) -> Sent {
    let query = EventStreamQuery {
        path_glob: Some("/system/bus".to_owned()),
        schema: Some("grant.ask@1".to_owned()),
        delivery: Some("latest".to_owned()),
        capacity: Some(16),
        include_retained: Some(false),
    };
    // The command can still succeed if the approval feed is unavailable.
    let warn = |err: &mut E, e: &ClientError| {
        if let Some(cause) = e.transport_cause() {
            let _ = writeln!(err, "Can't watch approvals. {}", cause.message(&hub.conn.url));
        }
    };
    let mut asks = hub.client.watch_events(&query).await
        .inspect_err(|e| warn(err, e))
        .ok();
    // Connected precedes the first event. Read it in the same loop so errors surface once.
    let mut me: Option<PrincipalId> = None;
    let client = hub.client.clone();
    let (path, schema, payload) = (body.path.clone(), body.schema.clone(), body.payload.clone());
    let mut task = tokio::spawn(async move { client.send_request(&body).await });
    let mut approval = None;
    loop {
        let next_ask = async {
            match asks.as_mut() {
                Some(stream) => stream.next_message().await,
                None => std::future::pending().await,
            }
        };
        tokio::select! {
            done = &mut task => {
                let reply = done.unwrap_or_else(|_| Err(ClientError::Timeout("request stopped".into())));
                return Sent { reply, approval };
            }
            message = next_ask => match message {
                Some(Ok(SseMessage::Event(frame))) => {
                    let Ok(ask) = serde_json::from_value::<GrantAskPayload>(frame.event.payload) else {
                        continue;
                    };
                    let mine = me.as_ref().is_none_or(|p| *p == ask.principal);
                    let same = ask.path == path && ask.schema == schema
                        && ask.payload_hash == compute_request_payload_hash(ask.thing_id, &schema, &payload);
                    if mine && same && approval.is_none() {
                        let short = text::short_approval_id(&ask.approval_id);
                        if !hub.json {
                            let _ = writeln!(
                                err,
                                "{doing} needs your approval. Waiting while someone allows it in the \
                                 Wrath app, or runs: wrath approvals allow {short}"
                            );
                        }
                        approval = Some(ask);
                    }
                }
                Some(Ok(SseMessage::Control(StreamControl::Connected { principal, .. }))) => me = Some(principal),
                Some(Ok(SseMessage::Control(_))) => {}
                Some(Err(e)) => {
                    warn(err, &e);
                    asks = None;
                }
                None => asks = None,
            },
        }
    }
}

/// Turns a request's outcome into "done" or a problem.
fn outcome(sent: &Sent, hub: &Hub, device: &Device, plan: &Planned) -> Result<Value, Problem> {
    let name = &device.name;
    let reply = match sent.reply.as_ref() {
        Ok(reply) => reply,
        // The hub toggles for whoever may turn the device on and off; this access may not.
        Err(ClientError::Api { status: 403, code, .. }) if code == "not_allowed" && plan.is_toggle() => {
            return Err(Problem::new(
                Exit::NotAllowed,
                "not_allowed",
                format!("This access can't turn {name} on or off, so it can't toggle it either."),
            ));
        }
        // Toggles are decided by the hub's routines engine; a hub without one cannot.
        Err(ClientError::Api { status: 400 | 404, code, .. })
            if plan.is_toggle() && (code == "unknown_path" || code == "unknown_device") =>
        {
            return Err(Problem::failed(
                "toggle_unavailable",
                format!(
                    "This hub has routines turned off, and they are what toggle {name}. Turn it on \
                     or off instead."
                ),
            ));
        }
        // The hub refuses a denied change with 403; one someone was asked to approve was not.
        Err(ClientError::Api { status: 403, code, .. }) if code == "not_allowed" => {
            return Err(denied(sent, name, plan));
        }
        // A number, choice, counter or timer in the hub refuses a value it does not take.
        Err(ClientError::Api { status: 422, .. }) if plan.schema.starts_with("helper.") => {
            return Err(Problem::failed(
                "not_accepted",
                format!("{name} didn't take that, so nothing changed. Run `wrath devices` to see what it takes."),
            ));
        }
        Err(e) => return Err(hub.problem(e)),
    };
    if plan.is_toggle() {
        if let Some((code, message)) = control::toggle_refusal(name, &reply.outcome.payload) {
            let exit = if code == "not_allowed" { Exit::NotAllowed } else { Exit::Failed };
            return Err(Problem::new(exit, code, message));
        }
    }
    if let Some(message) = control::helper_refusal(name, plan, &reply.outcome.payload) {
        return Err(Problem::failed("not_accepted", message));
    }
    let kind = effective_kind(device.kind, &plan.schema);
    // A door's or lock's own answer: one it sent and did not see finish may still be moving.
    if let Some((code, message)) = device_answer_words(&reply.outcome.payload, name, kind) {
        return Err(Problem::failed(code, message));
    }
    if let Some(refusal) = Refusal::of(&reply.outcome.payload) {
        return Err(Problem::failed(refusal.code(), refusal.message(name)));
    }
    let slow = SlowChange::of(kind);
    match &reply.outcome.kind {
        EventKind::Response { .. } => Ok(reply.outcome.payload.clone()),
        EventKind::Rejection { reason, .. } => Err(match reason {
            RejectionReason::Denied { .. } => denied(sent, name, plan),
            // Someone may have approved it late, and then the door started moving.
            RejectionReason::Timeout if sent.approval.is_some() && slow.is_some() => Problem::failed(
                "not_confirmed",
                format!(
                    "{} was not approved in time, or was approved late. {}",
                    plan.doing,
                    slow.map_or_else(String::new, |slow| slow.may_still_be_going(name))
                ),
            ),
            RejectionReason::Timeout if sent.approval.is_some() => Problem::failed(
                "approval_expired",
                format!("No one approved {} in time, so nothing changed.", lower_first(&plan.doing)),
            ),
            // The change was sent: a door the hub stopped waiting for may still be moving.
            RejectionReason::Timeout if slow.is_some() => Problem::failed(
                "not_confirmed",
                slow.map_or_else(String::new, |slow| slow.may_still_be_going(name)),
            ),
            RejectionReason::Timeout => Problem::failed(
                "device_timeout",
                format!(
                    "{name} didn't answer in time. Check that it is powered and in range, then try \
                     again."
                ),
            ),
            RejectionReason::NoRoute => Problem::failed(
                "not_connected",
                format!(
                    "Nothing is handling {name} right now; its integration may have stopped. Run \
                     `wrath status`."
                ),
            ),
            RejectionReason::RateLimited { retry_after_ms } => Problem::failed(
                "too_many_changes",
                format!(
                    "Too many changes to {name} at once. Try again in {} s.",
                    retry_after_ms.div_ceil(1000).max(1)
                ),
            ),
            RejectionReason::LoopDetected { .. } => Problem::failed(
                "loop_stopped",
                format!("The hub stopped this change to {name} because it would repeat itself."),
            ),
        }),
        _ => Ok(reply.outcome.payload.clone()),
    }
}

/// A change the hub refused: not approved when someone was asked, otherwise not allowed.
fn denied(sent: &Sent, name: &str, plan: &Planned) -> Problem {
    if sent.approval.is_some() {
        return Problem::new(Exit::NotAllowed, "not_approved", format!("{} was not approved.", plan.doing));
    }
    Problem::new(
        Exit::NotAllowed,
        "not_allowed",
        format!("This access token is not allowed to control {name}. Ask the hub's owner for access."),
    )
}

fn lower_first(text: &str) -> String {
    let mut chars = text.chars();
    match chars.next() {
        Some(first) => first.to_lowercase().chain(chars).collect(),
        None => String::new(),
    }
}

/// How `wrath` confirms a critical or protected change before it sends it, as
/// the app does (`docs/security.md`): it asks the person at the terminal, and a script says
/// `--yes`.
pub struct Confirm<'a> {
    /// Where the answer is read from.
    pub input: &'a mut dyn std::io::BufRead,
    /// Whether a person can answer (standard input is a terminal and the output is not JSON).
    pub interactive: bool,
}

/// Always confirm locks, garage doors and alarms, even on hubs without hazard metadata.
fn needs_confirmation(device: &Device, hazard: Option<&HazardClass>) -> bool {
    matches!(device.kind, DeviceKind::Lock | DeviceKind::GarageDoor | DeviceKind::Alarm)
        || matches!(hazard, Some(HazardClass::Critical | HazardClass::ProtectedLoad))
}

async fn run_action<W: Write, E: Write>(
    hub: &Hub,
    (words, verb): (&[String], &str),
    action: Action,
    wait: &crate::cli::WaitArgs,
    confirm: &mut Confirm<'_>,
    out: &mut W,
    err: &mut E,
) -> Done {
    let (devices, hazards) = hub.inventory().await?;
    // The hub can omit a command preview while busy. Use the mounted schemas for
    // capability, keyed by identity so a replacement never inherits an old match.
    let paths = hub.client.list_paths().await.map_err(|e| hub.problem(&e))?;
    let accepted: BTreeMap<_, _> = paths.paths.into_iter()
        .map(|record| (record.thing_id.id, record.schemas_accepted))
        .collect();
    let schemas = |device: &Device| -> Vec<String> {
        accepted.get(&device.id).into_iter()
            .flatten()
            .map(ToString::to_string)
            .collect()
    };
    let device = if words.is_empty() && matches!(action, Action::Arm(_) | Action::Disarm) {
        alarm(&devices, verb)?
    } else {
        let query = words.join(" ");
        let found = find::find_device(&devices, &query)
            .for_action(&action, schemas)
            .map_err(|cannot| Problem::failed("not_supported", cannot.0))?;
        pick_device(found, &query, verb)?
    };
    // A lock, door or the alarm may wait for approval and then for the device to confirm it.
    let deadline_ms = wait
        .wait
        .map_or_else(|| deadlines::default_deadline_ms(device.kind, 60_000), |secs| secs.saturating_mul(1000));
    // A change to a lock, garage door, cover, valve or the alarm is always sent, never
    // skipped on the state the hub holds: that state is stale while an earlier change is still
    // on its way, and the device has the last word (`docs/security.md`).
    let accepted = schemas(device);
    let done_words = control::done_words(&action);
    let asked = action.clone();
    let plan = control::plan(device, &accepted, action)
        .map_err(|cannot| Problem::failed("not_supported", cannot.0))?;
    if !matches!(asked, Action::Identify { .. })
        && needs_confirmation(device, hazards.get(&device.id))
        && !wait.yes
    {
        if !confirm.interactive {
            return Err(Problem::usage(
                "confirm_change",
                format!(
                    "{} needs your confirmation first, so nothing was sent. To send it without \
                     asking, run the same command with --yes.",
                    plan.doing
                ),
            ));
        }
        let _ = write!(err, "{}: type yes to send it: ", plan.doing);
        let _ = err.flush();
        let mut line = String::new();
        confirm
            .input
            .read_line(&mut line)
            .map_err(|e| Problem::failed("input_failed", format!("Couldn't read standard input: {e}.")))?;
        if !line.trim().eq_ignore_ascii_case("yes") {
            return Err(Problem::failed("cancelled", "Nothing was sent."));
        }
    }
    // A toggle goes to the hub, which decides on or off one toggle at a time per device.
    let path = Path::new(plan.via.as_deref().unwrap_or(device.path.as_str()))
        .map_err(|_| Problem::failed("bad_device", "The hub listed a device it cannot address."))?;
    let schema = SchemaName::parse(&plan.schema)
        .map_err(|_| Problem::failed("bad_device", "The hub listed a device it cannot address."))?;
    let body = SubmitRequestBody {
        path,
        schema,
        payload: plan.payload.clone(),
        deadline_ms: wrath_client::clamp_deadline_ms(deadline_ms),
        caused_by: None,
    };
    let sent = send_watching_approval(hub, body, &plan.doing, err).await;
    // A group answers for each of its devices: say which did it and which did not, never
    // "nothing changed" while some did.
    if let Ok(reply) = sent.reply.as_ref() {
        let group = matches!(reply.outcome.kind, EventKind::Response { .. })
            .then(|| control::group_outcome(&reply.outcome.payload))
            .flatten()
            .filter(|group| !group.is_complete());
        if let Some(group) = group {
            let devices = hub.devices().await.unwrap_or_default();
            let words = group.words(&device.name, done_words, |path| {
                devices.iter().find(|d| d.path.as_str() == path).map(|d| d.name.clone())
            });
            let code = if group.changed.is_empty() { "device_failed" } else { "partly_done" };
            return Err(Problem::failed(code, sanitize_terminal(&words)));
        }
    }
    let result = outcome(&sent, hub, device, &plan)?;
    let done = if plan.is_toggle() {
        control::toggled(&device.name, &result).ok_or_else(|| {
            Problem::failed("device_failed", format!("{} did not say whether it is on now.", device.name))
        })?
    } else {
        control::settled(&device.name, &plan, &result)
    };
    if let Some(message) = control::contradicted(&device.name, &plan, &result) {
        if hub.json {
            json_out(
                out,
                &json!({
                    "ok": false,
                    "device": { "id": device.id, "name": device.name, "room": device.room },
                    "done": done,
                    "approval_id": sent.approval.as_ref().map(|a| a.approval_id),
                    "result": result,
                }),
            )?;
        }
        return Err(Problem::failed("not_confirmed", message));
    }
    // A lock, garage door, cover, valve or the alarm takes the change at once and gets there
    // later: say what is true, never "is open" before it says it is.
    let progress = if control::takes_time(device) {
        let now = hub.devices().await.ok().and_then(|all| all.into_iter().find(|d| d.id == device.id));
        control::progress(now.as_ref().unwrap_or(device), &asked)
    } else {
        None
    };
    let done = progress.as_ref().map_or(done, |progress| progress.words(&device.name));
    if hub.json {
        return json_out(
            out,
            &json!({
                "ok": true,
                "device": { "id": device.id, "name": device.name, "room": device.room },
                "done": done,
                "asked": progress.as_ref().map(|progress| progress.asked),
                "now": progress.as_ref().map(|progress| progress.now.clone()),
                "approval_id": sent.approval.as_ref().map(|a| a.approval_id),
                "result": result,
            }),
        );
    }
    print(out, &format!("{done}\n"))?;
    // At a terminal a person is waiting to see it get there: wait, for a while, for the device
    // to say it has; a script is not kept waiting.
    if let Some(progress) = progress.filter(|progress| !progress.arrived()) {
        if std::io::IsTerminal::is_terminal(&std::io::stdout()) {
            let ended = wait_to_get_there(hub, device, &asked, std::time::Duration::from_millis(deadline_ms.min(MAX_WAIT_TO_GET_THERE_SECS * 1000))).await;
            let words = match ended {
                Some(there) => there.words(&device.name),
                None => progress.still_words(&device.name),
            };
            print(out, &format!("{words}\n"))?;
        }
    }
    Ok(())
}

/// Longest a command at a terminal waits for a slow device to say it got there.
const MAX_WAIT_TO_GET_THERE_SECS: u64 = 60;

/// Waits up to `limit` for `device` to report that it got where `asked` sent it, reading its
/// state again each time it reports anything. `None` when it has not in that time, or the
/// hub's event feed is not there to say.
async fn wait_to_get_there(
    hub: &Hub,
    device: &Device,
    asked: &Action,
    limit: std::time::Duration,
) -> Option<control::Progress> {
    let query = EventStreamQuery {
        path_glob: Some(device.path.as_str().to_owned()),
        schema: None,
        delivery: Some("latest".to_owned()),
        capacity: Some(16),
        include_retained: Some(false),
    };
    let mut stream = hub.client.watch_events(&query).await.ok()?;
    let watch = async {
        // It may have got there before the feed opened.
        loop {
            let now = hub.devices().await.ok()?.into_iter().find(|d| d.id == device.id)?;
            let progress = control::progress(&now, asked)?;
            if progress.arrived() {
                return Some(progress);
            }
            loop {
                match stream.next_message().await {
                    Some(Ok(SseMessage::Event(_))) => break,
                    Some(Ok(SseMessage::Control(_))) => {}
                    Some(Err(_)) | None => return None,
                }
            }
        }
    };
    tokio::time::timeout(limit, watch).await.ok().flatten()
}

pub async fn control<W: Write, E: Write>(
    hub: &Hub,
    args: &DeviceArgs,
    action: Action,
    verb: &str,
    confirm: &mut Confirm<'_>,
    out: &mut W,
    err: &mut E,
) -> Done {
    run_action(hub, (&args.device, verb), action, &args.wait, confirm, out, err).await
}

/// Asks a physical device to blink, flash or beep so a person can find it.
pub async fn identify<W: Write, E: Write>(
    hub: &Hub,
    device: &[String],
    seconds: Option<u16>,
    confirm: &mut Confirm<'_>,
    out: &mut W,
    err: &mut E,
) -> Done {
    let wait = crate::cli::WaitArgs { wait: None, yes: true };
    run_action(hub, (device, "devices identify"), Action::Identify { seconds }, &wait, confirm, out, err).await
}

/// The settings `wrath set` knows, for messages.
const SET_WORDS: &str =
    "brightness, color, temperature, position, volume, speed, color-temp, value, option, count or timer";

/// What `wrath set <device> <setting> <value>` asks for, from the last two words.
fn set_action(setting: &str, value: &str, device: &str) -> Result<Action, Problem> {
    let word = setting.to_ascii_lowercase().replace(['-', '_'], "");
    match word.as_str() {
        "color" | "colour" => control::parse_color(value)
            .map(|c| Action::SetColor {
                hue: c.hue,
                saturation: c.saturation,
            })
            .map_err(|err| {
                Problem::usage(
                    "bad_value",
                    format!(
                        "\"{value}\" is not a valid color ({err}). For example: wrath set \"{device}\" color #FF6A00 or wrath set \"{device}\" color orange"
                    ),
                )
            }),
        // A number that lives in the hub.
        "value" | "number" | "to" => control::parse_value(value).map(Action::SetValue).ok_or_else(|| {
            Problem::usage(
                "bad_value",
                format!("\"{value}\" is not a number. For example: wrath set \"{device}\" value 40"),
            )
        }),
        // A choice that lives in the hub: one of its options, or next or previous.
        "option" | "choice" | "choose" | "select" => Ok(Action::Choose(value.to_owned())),
        "count" | "counter" => control::Count::parse(value).map(Action::Count).ok_or_else(|| {
            Problem::usage(
                "bad_value",
                format!("A count goes up, down or is reset. For example: wrath set \"{device}\" count up"),
            )
        }),
        "mode" => control::ThermostatMode::parse(value).map(Action::Mode).ok_or_else(|| {
            Problem::usage(
                "bad_value",
                format!("A thermostat's mode is heat, cool, auto or off. For example: wrath set \"{device}\" mode heat"),
            )
        }),
        "timer" => control::TimerCommand::parse(value).map(Action::Timer).ok_or_else(|| {
            Problem::usage(
                "bad_value",
                format!(
                    "A timer can start, pause, resume, cancel or finish, or start for a time such \
                     as 5m. For example: wrath set \"{device}\" timer start"
                ),
            )
        }),
        _ => {
            let setting = Setting::parse(setting).ok_or_else(|| {
                Problem::usage(
                    "unknown_setting",
                    format!(
                        "\"{setting}\" is not a setting wrath knows. Use {SET_WORDS}, for example: \
                         wrath set \"{device}\" brightness 40"
                    ),
                )
            })?;
            let number = control::parse_value(value).ok_or_else(|| {
                Problem::usage(
                    "bad_value",
                    format!(
                        "\"{value}\" is not a number. For example: wrath set lamp {} 40",
                        setting.word().replace(' ', "-")
                    ),
                )
            })?;
            Ok(Action::Set(setting, number))
        }
    }
}

pub async fn set<W: Write, E: Write>(
    hub: &Hub,
    args: &SetArgs,
    confirm: &mut Confirm<'_>,
    out: &mut W,
    err: &mut E,
) -> Done {
    let n = args.words.len();
    // Two words are a device and a value with the setting left out: say so, with the command
    // that works, before asking the hub anything.
    if let [device, value] = args.words.as_slice() {
        return Err(Problem::usage(
            "missing_setting",
            format!(
                "Say which setting to change before the value, for example: wrath set \"{device}\" brightness {value}, \
                 or wrath set \"{device}\" value {value} for a number that lives in the hub. wrath set --help lists \
                 every setting."
            ),
        ));
    }
    let (device_words, tail) = args.words.split_at(n - 2);
    let action = set_action(&tail[0], &tail[1], &device_words.join(" "))?;
    run_action(hub, (device_words, "set"), action, &args.wait, confirm, out, err).await
}

fn alarm<'a>(devices: &'a [Device], verb: &str) -> Result<&'a Device, Problem> {
    let alarms: Vec<&Device> = devices.iter().filter(|d| d.kind == DeviceKind::Alarm).collect();
    match alarms.as_slice() {
        [one] => Ok(one),
        [] => Err(Problem::not_found(
            "no_alarm",
            "This home has no alarm. Run `wrath devices` to see what it has.",
        )),
        many => {
            let labels: Vec<String> = many.iter().map(|d| find::label(d)).collect();
            Err(Problem::usage(
                "ambiguous_device",
                format!(
                    "This home has {} alarms: {}. Say which one, for example: wrath {verb} \"{}\"",
                    labels.len(),
                    labels.join(", "),
                    labels[0]
                ),
            ))
        }
    }
}

pub async fn arm<W: Write, E: Write>(
    hub: &Hub,
    args: &ArmArgs,
    confirm: &mut Confirm<'_>,
    out: &mut W,
    err: &mut E,
) -> Done {
    let mode = match args.mode {
        CliArmMode::Home => ArmMode::Home,
        CliArmMode::Away => ArmMode::Away,
        CliArmMode::Night => ArmMode::Night,
    };
    let verb = format!("arm {}", mode.word());
    run_action(hub, (&args.device, &verb), Action::Arm(mode), &args.wait, confirm, out, err).await
}

pub async fn disarm<W: Write, E: Write>(
    hub: &Hub,
    args: &OptionalDeviceArgs,
    confirm: &mut Confirm<'_>,
    out: &mut W,
    err: &mut E,
) -> Done {
    run_action(hub, (&args.device, "disarm"), Action::Disarm, &args.wait, confirm, out, err).await
}

// ---------------------------------------------------------------------------------------
// Routines and scenes
// ---------------------------------------------------------------------------------------

/// Sends one routines-engine request and returns its answer's payload.
pub(crate) async fn manage(hub: &Hub, schema: &str, payload: Value, what: &str) -> Result<Value, Problem> {
    let body = SubmitRequestBody {
        path: Path::new(ROUTINES_PATH).expect("static path valid"),
        schema: SchemaName::parse(schema).expect("static schema valid"),
        payload,
        deadline_ms: 30_000,
        caused_by: None,
    };
    let unavailable = || {
        Problem::failed(
            "routines_unavailable",
            format!("{what} are not available on this hub: its routines engine is not running."),
        )
    };
    let not_allowed = || {
        Problem::new(
            Exit::NotAllowed,
            "not_allowed",
            format!("This access token is not allowed to see or run {}. Ask the hub's owner for access.", what.to_lowercase()),
        )
    };
    let reply = match hub.client.send_request(&body).await {
        Ok(reply) => reply,
        Err(ClientError::Api { status: 403, code, .. }) if code == "not_allowed" => return Err(not_allowed()),
        Err(ClientError::Api { status: 400 | 404, code, .. })
            if code == "unknown_path" || code == "unknown_device" =>
        {
            return Err(unavailable())
        }
        Err(e) => return Err(hub.problem(&e)),
    };
    match &reply.outcome.kind {
        EventKind::Rejection { reason: RejectionReason::NoRoute, .. } => Err(unavailable()),
        EventKind::Rejection { reason: RejectionReason::Denied { .. }, .. } => Err(not_allowed()),
        EventKind::Rejection { .. } => Err(Problem::failed(
            "routines_busy",
            "The routines engine didn't answer in time. Try again.",
        )),
        _ => {
            let payload = reply.outcome.payload.clone();
            if schema == SCENE_ACTIVATE && wrath_protocol::answer::has_scene_results(&reply.outcome) {
                return Ok(payload);
            }
            if payload.get("ok").and_then(Value::as_bool) == Some(false) {
                let message = payload
                    .get("error")
                    .and_then(Value::as_str)
                    .unwrap_or("The routines engine refused the request.");
                return Err(Problem::failed("refused", sanitize_terminal(message)));
            }
            Ok(payload)
        }
    }
}

/// A calm title from an id: `flow-garage-motion` -> `Garage Motion`.
fn title_from_id(id: &str) -> String {
    if id.starts_with(wrath_routines::routine_name::ROUTINE_ID_PREFIX) {
        return wrath_routines::routine_name::name_from_id(id);
    }
    let trimmed = id
        .strip_prefix("flow-")
        .or_else(|| id.strip_prefix("scene-"))
        .unwrap_or(id);
    trimmed
        .split(['-', '_', '.'])
        .filter(|w| !w.is_empty())
        .map(text::capitalize)
        .collect::<Vec<_>>()
        .join(" ")
}

pub(crate) fn display_name(item: &Value) -> String {
    let id = item.get("id").and_then(Value::as_str).unwrap_or_default();
    item.get("name")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|n| !n.is_empty())
        .map(str::to_owned)
        .unwrap_or_else(|| title_from_id(id))
}

/// The one item of `items` called `query` (by name, by id, or by name without the number the
/// app adds to tell two routines apart), or the problem that says why there isn't one.
pub(crate) fn pick_named<'a>(items: &'a [Value], query: &str, what: &str) -> Result<&'a Value, Problem> {
    let wanted = find::normalize(query);
    if wanted.is_empty() {
        return Err(Problem::usage("empty_name", format!("Give the {what}'s name.")));
    }
    let without_number = |name: &str| {
        let trimmed = name.trim_end_matches(|c: char| c.is_ascii_digit()).trim_end();
        find::normalize(if trimmed.is_empty() { name } else { trimmed })
    };
    let exact: Vec<&Value> = items
        .iter()
        .filter(|item| {
            find::normalize(&display_name(item)) == wanted
                || item.get("id").and_then(Value::as_str).is_some_and(|id| find::normalize(id) == wanted)
        })
        .collect();
    let mut matches: Vec<&Value> = if exact.is_empty() {
        items
            .iter()
            .filter(|item| {
                let name = display_name(item);
                // `Evening Lamp 1` still finds a routine the app now names `Evening lamp`.
                without_number(&name) == wanted || find::normalize(&name) == without_number(query)
            })
            .collect()
    } else {
        exact
    };
    // Spelled without its accents ("Cafe" for "Café"): found only while one fits.
    if matches.is_empty() {
        let loose = find::loose(query);
        matches = items.iter().filter(|item| find::loose(&display_name(item)) == loose).collect();
    }
    match matches.as_slice() {
        [one] => Ok(*one),
        [] => {
            let names: Vec<String> = items.iter().map(display_name).collect();
            let hint = if names.is_empty() {
                format!(" This hub has no {what}s yet.")
            } else {
                format!(" The {what}s are: {}.", names.join(", "))
            };
            Err(Problem::not_found(
                &format!("unknown_{what}"),
                format!("No {what} is called \"{query}\".{hint}"),
            ))
        }
        many if what == "scene" && many.iter().any(|s| s["source"] == "integration") => {
            let names: Vec<_> = many.iter().map(|s| format!(
                "{} ({})", display_name(s), s["id"].as_str().unwrap_or_default()
            )).collect();
            Err(Problem::usage("ambiguous_scene", format!(
                "\"{query}\" matches more than one scene. Use an ID: {}.", names.join(", ")
            )))
        }
        many => {
            let names: Vec<String> = many.iter().map(|item| display_name(item)).collect();
            Err(Problem::usage(
                &format!("ambiguous_{what}"),
                format!(
                    "\"{query}\" could be {} {what}s: {}. Say which one, or rename one so each has its own name.",
                    many.len(),
                    names.join(", ")
                ),
            ))
        }
    }
}

/// A routine's condition in a few words, for "it only runs when ...".
fn condition_words(condition: &Value, devices: &[Device], unit: TempUnit) -> String {
    let device_name = |path: &str| {
        devices
            .iter()
            .find(|d| d.path.as_str() == path)
            .map(|d| d.name.clone())
            .unwrap_or_else(|| title_from_id(path.rsplit('/').next().unwrap_or(path)))
    };
    match condition.get("kind").and_then(Value::as_str) {
        Some("sun") => match condition.get("daytime").and_then(Value::as_bool) {
            Some(true) => "it's daytime".to_owned(),
            _ => "it's dark".to_owned(),
        },
        Some("time") => {
            let predicate = condition.get("predicate").cloned().unwrap_or(Value::Null);
            time_words(&predicate)
        }
        Some("state") => {
            let name = device_name(condition.get("path").and_then(Value::as_str).unwrap_or_default());
            let predicate = condition.get("predicate").cloned().unwrap_or(Value::Null);
            let pointer = predicate.get("pointer").and_then(Value::as_str).unwrap_or_default();
            let value = predicate.get("value");
            let threshold = predicate.get("threshold").and_then(Value::as_f64);
            match (predicate.get("op").and_then(Value::as_str), pointer, value) {
                (Some("field_equals"), "locked", Some(Value::Bool(true))) => format!("{name} is locked"),
                (Some("field_equals"), "locked", Some(Value::Bool(false))) => format!("{name} is unlocked"),
                (Some("field_equals"), "on", Some(Value::Bool(true))) => format!("{name} is on"),
                (Some("field_equals"), "on", Some(Value::Bool(false))) => format!("{name} is off"),
                (Some("field_equals"), "occupied", Some(Value::Bool(true))) => "someone is home".to_owned(),
                (Some("field_equals"), "occupied", Some(Value::Bool(false))) => "nobody is home".to_owned(),
                (Some("field_equals"), "state", Some(Value::String(s))) if s == "home" => {
                    format!("{name} is home")
                }
                (Some("greater_than"), "celsius" | "temperature_c", _) => {
                    format!("{name} is above {}", temp(threshold.unwrap_or_default(), unit))
                }
                (Some("less_than"), "celsius" | "temperature_c", _) => {
                    format!("{name} is below {}", temp(threshold.unwrap_or_default(), unit))
                }
                (Some("field_equals"), pointer, Some(value)) if !pointer.is_empty() => {
                    format!("{name}'s {} is {}", field_words(pointer), value_words(value))
                }
                (Some("greater_than" | "greater_or_equal"), pointer, _) if !pointer.is_empty() => {
                    format!("{name}'s {} is above {}", field_words(pointer), threshold.unwrap_or_default())
                }
                (Some("less_than" | "less_or_equal"), pointer, _) if !pointer.is_empty() => {
                    format!("{name}'s {} is below {}", field_words(pointer), threshold.unwrap_or_default())
                }
                _ => format!("{name} is in its chosen state"),
            }
        }
        _ => "its conditions are met".to_owned(),
    }
}

/// A time condition in words: `it's between 10:00 PM and 6:30 AM`, `it's Monday or Saturday`.
fn time_words(predicate: &Value) -> String {
    let number = |key: &str| predicate.get(key).and_then(Value::as_u64).and_then(|n| u8::try_from(n).ok());
    let clock = |hour: u8, minute: u8| wrath_routines::names::format_time_12h(hour, minute);
    match predicate.get("op").and_then(Value::as_str) {
        Some("day_of_week") => {
            let days: Vec<&str> = predicate
                .get("days")
                .and_then(Value::as_array)
                .map(|days| days.iter().filter_map(Value::as_str).filter_map(day_name).collect())
                .unwrap_or_default();
            match days.split_last() {
                None => "it's one of its days".to_owned(),
                Some((last, [])) => format!("it's {last}"),
                Some((last, rest)) => format!("it's {} or {last}", rest.join(", ")),
            }
        }
        Some("time_of_day") => match (number("hour"), number("minute"), number("end_hour")) {
            (Some(hour), Some(minute), Some(end_hour)) => format!(
                "it's between {} and {}",
                clock(hour, minute),
                clock(end_hour, number("end_minute").unwrap_or(0))
            ),
            (Some(hour), Some(minute), None) => format!("it's {}", clock(hour, minute)),
            _ => "it's within its hours".to_owned(),
        },
        _ => "it's within its hours".to_owned(),
    }
}

/// `mon` -> `Monday`.
fn day_name(day: &str) -> Option<&'static str> {
    Some(match day {
        "mon" => "Monday",
        "tue" => "Tuesday",
        "wed" => "Wednesday",
        "thu" => "Thursday",
        "fri" => "Friday",
        "sat" => "Saturday",
        "sun" => "Sunday",
        _ => return None,
    })
}

/// A reading's field in words: `/target_celsius` -> `target celsius`.
fn field_words(pointer: &str) -> String {
    pointer.trim_start_matches('/').replace(['/', '.', '_'], " ")
}

/// A value a condition waits for, in words.
fn value_words(value: &Value) -> String {
    match value {
        Value::String(text) => sanitize_terminal(text),
        Value::Bool(true) => "on".to_owned(),
        Value::Bool(false) => "off".to_owned(),
        other => other.to_string(),
    }
}

pub async fn routines<W: Write>(hub: &Hub, command: Option<&RoutinesCommand>, out: &mut W) -> Done {
    let payload = manage(hub, ROUTINE_LIST, json!({}), "Routines").await?;
    let flows = payload["flows"].as_array().map(Vec::as_slice).unwrap_or_default();
    if let Some(RoutinesCommand::Run {
        routine,
        check_conditions,
    }) = command
    {
        return run_routine(hub, flows, &routine.join(" "), *check_conditions, out).await;
    }
    let runs = &payload["runs"];
    if let Some(RoutinesCommand::Show { routine }) = command {
        let mut detail = pick_named(flows, &routine.join(" "), "routine")?.clone();
        detail["name"] = display_name(&detail).into();
        detail["enabled"] = detail["enabled"].as_bool().unwrap_or(true).into();
        detail["last_run"] = runs[detail["id"].as_str().unwrap_or_default()].clone();
        if hub.json {
            return json_out(out, &detail);
        }
        let devices = hub.devices().await?;
        return print(out, &inspect::routine_card(&detail, &devices, hub.unit));
    }
    let list: Vec<Value> = flows
        .iter()
        .map(|f| {
            let id = f.get("id").and_then(Value::as_str).unwrap_or_default();
            let mut item = json!({
                "id": f.get("id").cloned().unwrap_or(Value::Null),
                "name": display_name(f),
                "enabled": f.get("enabled").and_then(Value::as_bool).unwrap_or(true),
            });
            // How it went the last time it was due: ran, ran late, missed, didn't finish.
            if let Some(run) = runs.get(id).filter(|run| run.is_object()) {
                item["last_run"] = run.clone();
            }
            item
        })
        .collect();
    if hub.json {
        return json_out(out, &json!({ "routines": list }));
    }
    if list.is_empty() {
        return print(out, "No routines yet. Make one with: wrath routines add \"At sunset, turn on the porch light\"\n");
    }
    let any_run = list.iter().any(|r| r.get("last_run").is_some());
    let rows: Vec<Vec<String>> = list
        .iter()
        .map(|r| {
            let on = r["enabled"].as_bool().unwrap_or(true);
            let mut row = vec![
                r["name"].as_str().unwrap_or_default().to_owned(),
                if on { "On" } else { "Off" }.to_owned(),
            ];
            if any_run {
                row.push(r["last_run"]["summary"].as_str().unwrap_or_default().to_owned());
            }
            row
        })
        .collect();
    let headers: &[&str] = if any_run { &["Routine", "State", "Last run"] } else { &["Routine", "State"] };
    print(out, &text::table(headers, &rows))
}

async fn run_routine<W: Write>(
    hub: &Hub,
    flows: &[Value],
    query: &str,
    check_conditions: bool,
    out: &mut W,
) -> Done {
    let chosen = pick_named(flows, query, "routine")?;
    let id = chosen.get("id").and_then(Value::as_str).unwrap_or_default().to_owned();
    let name = display_name(chosen);
    if let Some(gone) = missing_target(hub, chosen).await? {
        return Err(Problem::failed(
            "device_gone",
            format!(
                "{name} didn't run: a device it changes is no longer in the hub ({gone}). Change \
                 the routine in the app, or add the device back."
            ),
        ));
    }
    let result = manage(
        hub,
        ROUTINE_RUN,
        json!({ "id": id, "check_conditions": check_conditions }),
        "Routines",
    )
    .await?;
    if result.get("ok").and_then(Value::as_bool) == Some(false) {
        return Err(Problem::failed(
            "routine_failed",
            format!("{name} didn't run: the hub could not start it. Try again in a moment."),
        ));
    }
    let ran = result.get("ran").and_then(Value::as_bool).unwrap_or(false);
    let not_run = result.get("not_run").cloned().unwrap_or(Value::Null);
    if hub.json {
        return json_out(
            out,
            &json!({
                "ok": true,
                "routine": { "id": id, "name": name },
                "ran": ran,
                "not_run": not_run,
            }),
        );
    }
    if ran {
        return print(out, &format!("Ran {name}.\n"));
    }
    match not_run.get("reason").and_then(Value::as_str) {
        Some("condition_not_met") => {
            let index = not_run.get("condition").and_then(Value::as_u64).unwrap_or(0) as usize;
            let condition = chosen
                .get("conditions")
                .and_then(Value::as_array)
                .and_then(|all| all.get(index))
                .cloned()
                .unwrap_or(Value::Null);
            let devices = hub.devices().await.unwrap_or_default();
            print(
                out,
                &format!(
                    "{name} didn't run: it only runs when {}, and right now that isn't so.\n",
                    condition_words(&condition, &devices, hub.unit)
                ),
            )
        }
        Some("reading_missing") => {
            let index = not_run.get("condition").and_then(Value::as_u64).unwrap_or(0) as usize;
            let condition = chosen
                .get("conditions")
                .and_then(Value::as_array)
                .and_then(|all| all.get(index))
                .cloned()
                .unwrap_or(Value::Null);
            let devices = hub.devices().await.unwrap_or_default();
            print(out, &format!("{name} didn't run: {}\n", missing_reading_words(&condition, &devices, hub.unit)))
        }
        _ => Err(Problem::failed(
            "routine_busy",
            format!("{name} is already running. Try again when it has finished."),
        )),
    }
}

/// Why a condition could not be checked: the hub has no reading for it, never "it isn't so".
fn missing_reading_words(condition: &Value, devices: &[Device], unit: TempUnit) -> String {
    let when = condition_words(condition, devices, unit);
    if condition.get("kind").and_then(Value::as_str) == Some("sun") {
        format!(
            "it only runs when {when}, and the hub has no reading of the sun to tell. Add the \
             Sunrise and sunset integration, or check that it is running."
        )
    } else {
        format!(
            "it only runs when {when}, and the hub has no reading from that device to tell. Check \
             that the device is in the hub and reporting."
        )
    }
}

pub async fn scenes<W: Write>(hub: &Hub, command: Option<&ScenesCommand>, out: &mut W) -> Done {
    let inventory = hub.client.device_policies().await.map_err(|e| hub.problem(&e))?;
    let integrations = inventory.integration_scenes;
    let show = matches!(command, Some(ScenesCommand::Show { .. }));
    let mut scenes: Vec<Value> = match manage(hub, SCENE_LIST, json!({}), "Scenes").await {
        Ok(mut payload) => payload.get_mut("scenes").and_then(Value::as_array_mut).into_iter().flatten()
            .map(|scene| {
                let mut item = json!({
                    "id": scene.get("id"), "name": display_name(scene),
                    "source": "saved", "devices": scene_devices(scene),
                });
                if show {
                    item["entries"] = scene["entries"].take();
                }
                item
            })
            .collect(),
        Err(e) if e.code == "routines_unavailable" && !integrations.is_empty()
            && !matches!(command, Some(ScenesCommand::Save { .. })) => Vec::new(),
        Err(e) => return Err(e),
    };
    // The colon cannot occur in a saved id. Resolve recalls from this scoped inventory.
    scenes.extend(integrations.iter().map(|s| json!({
        "id": format!("integration:{}", s.id), "name": s.name, "source": "integration",
        "room": s.room, "room_id": s.room_id,
    })));
    let query = match command {
        Some(ScenesCommand::Save { name, set, room }) => {
            return save_scene(hub, &scenes, inventory.devices, &name.join(" "), set, room, out).await;
        }
        Some(ScenesCommand::Show { scene } | ScenesCommand::Activate { scene } | ScenesCommand::Remove { scene }
            | ScenesCommand::Rename { scene, .. }) => scene.join(" "),
        None => {
            if hub.json {
                return json_out(out, &json!({ "scenes": scenes }));
            }
            if scenes.is_empty() {
                return print(out, "No scenes yet. Save one with: wrath scenes save \"Movie night\"\n");
            }
            let rows: Vec<Vec<String>> = scenes.iter().map(|s| vec![
                shown_exactly(s["name"].as_str().unwrap_or_default()),
                if s["source"] == "saved" { "Saved" } else { "Integration" }.into(),
                s["devices"].as_u64().map(|n| n.to_string()).unwrap_or_default(),
                s["room"].as_str().unwrap_or_default().to_owned(),
            ]).collect();
            return print(out, &text::table(&["Scene", "Source", "Devices", "Room"], &rows));
        }
    };
    let chosen = pick_named(&scenes, &query, "scene")?;
    if show {
        if hub.json {
            return json_out(out, chosen);
        }
        return print(out, &inspect::scene_card(chosen, &inventory.devices, hub.unit));
    }
    let id = chosen.get("id").and_then(Value::as_str).unwrap_or_default().to_owned();
    let name = display_name(chosen);
    if let Some(integration_id) = id.strip_prefix("integration:") {
        if !matches!(command, Some(ScenesCommand::Activate { .. })) {
            return Err(Problem::usage("read_only_scene", format!(
                "{name} comes from an integration. Rename or remove it in that integration's app."
            )));
        }
        let scene = uuid::Uuid::parse_str(integration_id).ok()
            .and_then(|id| integrations.iter().find(|s| s.id == id))
            .ok_or_else(|| Problem::not_found("unknown_scene", "That scene is no longer available."))?;
        let reply = hub.client.send_request(&SubmitRequestBody {
            path: scene.path.clone(),
            schema: SchemaName::parse("scene@1").expect("static schema valid"),
            payload: json!({"active": true}),
            deadline_ms: 30_000,
            caused_by: None,
        }).await.map_err(|e| hub.problem(&e))?;
        if let Some(refusal) = Refusal::of(&reply.outcome.payload) {
            return Err(Problem::failed(refusal.code(), refusal.message(&name)));
        }
        if !matches!(reply.outcome.kind, EventKind::Response { .. })
            || reply.outcome.payload["active"] == false
        {
            return Err(Problem::failed("not_confirmed", format!("The integration did not confirm {name}.")));
        }
        if hub.json {
            return json_out(out, &json!({"ok": true, "scene": chosen}));
        }
        return print(out, &format!("Activated {}.\n", sanitize_terminal(&name)));
    }
    match command {
        Some(ScenesCommand::Rename { to, .. }) => return rename_scene(hub, &scenes, chosen, to, out).await,
        Some(ScenesCommand::Remove { .. }) => return remove_scene(hub, chosen, out).await,
        _ => {}
    }
    let result = manage(hub, SCENE_ACTIVATE, json!({ "id": id }), "Scenes").await?;
    let count = |key: &str| result.get(key).and_then(Value::as_u64).unwrap_or(0);
    let (requested, confirmed, rejected) = (count("requested"), count("confirmed"), count("rejected"));
    let (no_answer, not_sent) = (count("no_answer"), count("not_sent"));
    let devices = inventory.devices;
    let device_count = chosen["devices"].as_u64().unwrap_or_default() as usize;
    let names = |key: &str| names_for_paths(&devices, result.get(key).unwrap_or(&Value::Null));
    let outcome = SceneOutcome {
        requested,
        confirmed,
        rejected,
        unresolved: count("unresolved"),
        no_answer,
        not_sent,
        refused_names: refused_with_reasons(
            &devices,
            result.get("refused").unwrap_or(&Value::Null),
            result.get("refused_paths").unwrap_or(&Value::Null),
        ),
        no_answer_names: names("no_answer_paths"),
        not_sent_names: names("not_sent_paths"),
        gone_names: names("unresolved_paths"),
        waiting: count("waiting_approval"),
        waiting_names: names("waiting_approval_paths"),
    };
    let ok = result["ok"] != false;
    if hub.json {
        json_out(
            out,
            &json!({
                "ok": ok,
                "scene": { "id": id, "name": name },
                "devices": device_count,
                "requested": requested,
                "confirmed": confirmed,
                "rejected": rejected,
                "unresolved": count("unresolved"),
                "no_answer": no_answer,
                "not_sent": not_sent,
                "refused_devices": names("refused_paths"),
                "refused": result.get("refused").and_then(Value::as_array).map(|all| {
                    all.iter()
                        .map(|item| {
                            let path = item.get("path").cloned().unwrap_or(Value::Null);
                            json!({
                                "device": names_for_paths(&devices, &json!([path])).pop(),
                                "reason": item.get("reason").cloned().unwrap_or(Value::Null),
                            })
                        })
                        .collect::<Vec<_>>()
                }).unwrap_or_default(),
                "no_answer_devices": outcome.no_answer_names,
                "not_sent_devices": outcome.not_sent_names,
                "gone_devices": outcome.gone_names,
                "waiting_approval": outcome.waiting,
                "waiting_approval_devices": outcome.waiting_names,
            }),
        )?;
        if ok {
            return Ok(());
        }
    }
    let line = activated_line(&name, device_count, &outcome);
    if !ok {
        return Err(Problem::failed("scene_not_confirmed", line.trim_end()));
    }
    print(out, &line)
}

/// The first device a routine changes that the hub no longer has, by its path, or `None`
/// when every one is there.
async fn missing_target(hub: &Hub, routine: &Value) -> Result<Option<String>, Problem> {
    let targets: Vec<&str> = routine
        .get("emit_actions")
        .and_then(Value::as_array)
        .map(|actions| {
            actions
                .iter()
                .filter_map(|action| action.get("target_path").and_then(Value::as_str))
                .collect()
        })
        .unwrap_or_default();
    if targets.is_empty() {
        return Ok(None);
    }
    let paths = hub.client.list_paths().await.map_err(|e| hub.problem(&e))?.paths;
    Ok(targets
        .into_iter()
        .find(|target| !paths.iter().any(|known| known.primary_path.as_str() == *target))
        .map(str::to_owned))
}

/// The devices a scene sets: its entries counted by device. A device can be kept under more
/// than one kind of setting (a switch that lives in the hub is kept as an on/off switch and as
/// a helper), and a person counts it once.
fn scene_devices(scene: &Value) -> usize {
    scene
        .get("entries")
        .and_then(Value::as_array)
        .map_or(0, |entries| {
            entries
                .iter()
                .filter_map(|entry| entry.get("target_path").and_then(Value::as_str))
                .collect::<std::collections::BTreeSet<_>>()
                .len()
        })
}

/// The names of the devices at `paths` (a JSON list of paths), as people know them. A device
/// the hub no longer has is named by the last part of its path.
fn names_for_paths(devices: &[Device], paths: &Value) -> Vec<String> {
    paths
        .as_array()
        .map(|paths| {
            paths
                .iter()
                .filter_map(Value::as_str)
                .map(|path| {
                    devices
                        .iter()
                        .find(|device| device.path.as_str() == path)
                        .map(|device| device.name.clone())
                        .unwrap_or_else(|| path.rsplit('/').next().unwrap_or(path).to_owned())
                })
                .map(|name| sanitize_terminal(&name))
                .collect()
        })
        .unwrap_or_default()
}

/// Each device that refused a setting, by name, with why when the hub said: "Blinds: it does
/// not take that value", or the reason alone when it already names the device.
fn refused_with_reasons(devices: &[Device], refused: &Value, paths: &Value) -> Vec<String> {
    let names = names_for_paths(devices, paths);
    let path_list: Vec<&str> = paths.as_array().map(|p| p.iter().filter_map(Value::as_str).collect()).unwrap_or_default();
    names
        .into_iter()
        .zip(path_list)
        .map(|(name, path)| {
            let reasons: Vec<String> = refused
                .as_array()
                .map(|all| {
                    all.iter()
                        .filter(|item| item.get("path").and_then(Value::as_str) == Some(path))
                        .filter_map(|item| item.get("reason").and_then(Value::as_str))
                        .map(sanitize_terminal)
                        .collect()
                })
                .unwrap_or_default();
            match reasons.first() {
                None => name,
                Some(reason) if reason.starts_with(&name) => reason.clone(),
                Some(reason) => format!("{name}: {reason}"),
            }
        })
        .collect()
}

/// What activating a scene did, setting by setting, as the routines engine answers.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
struct SceneOutcome {
    /// Settings sent to devices.
    requested: u64,
    /// Settings the devices confirmed.
    confirmed: u64,
    /// Settings refused.
    rejected: u64,
    /// Settings not sent because their device is gone.
    unresolved: u64,
    /// Settings sent whose answer did not come in time: the device may have applied them.
    no_answer: u64,
    /// Settings never sent because the scene ran out of time first.
    not_sent: u64,
    /// The devices that refused, by name.
    refused_names: Vec<String>,
    /// The devices sent a setting that did not answer in time, by name.
    no_answer_names: Vec<String>,
    /// The devices never sent their setting, by name.
    not_sent_names: Vec<String>,
    /// The devices that are gone, by the last part of their path.
    gone_names: Vec<String>,
    /// Settings for a lock, garage door, cover, valve or the alarm that wait for a person to
    /// allow them.
    waiting: u64,
    /// The devices whose setting waits for approval, by name.
    waiting_names: Vec<String>,
}

/// ` (A, B)` when `names` has any, else nothing.
fn named(names: &[String]) -> String {
    if names.is_empty() {
        String::new()
    } else {
        format!(" ({})", names.join(", "))
    }
}

/// The line `wrath scenes activate` prints: the devices set when everything went through, and
/// settings only when part of it did not, because then it is truly per setting.
fn activated_line(name: &str, devices: usize, outcome: &SceneOutcome) -> String {
    let SceneOutcome {
        requested,
        confirmed,
        rejected,
        unresolved,
        no_answer,
        not_sent,
        refused_names,
        no_answer_names,
        not_sent_names,
        gone_names,
        waiting,
        waiting_names,
    } = outcome;
    let (requested, confirmed, rejected, unresolved, no_answer, not_sent) =
        (*requested, *confirmed, *rejected, *unresolved, *no_answer, *not_sent);
    let waiting = *waiting;
    if confirmed == requested && rejected == 0 && unresolved == 0 && no_answer == 0 && not_sent == 0 && waiting == 0 {
        return format!("Activated {name}: {} set\n", text::count(devices, "device", "devices"));
    }
    let total = requested.saturating_add(unresolved);
    let prefix = if confirmed == 0 { "" } else { "Activated " };
    let mut line = format!("{prefix}{name}: {confirmed} of {total} settings applied");
    if rejected > 0 {
        let refused = if refused_names.iter().any(|name| name.contains(':')) {
            format!(" ({})", refused_names.join("; "))
        } else {
            named(refused_names)
        };
        line.push_str(&format!(", {rejected} refused{refused}"));
    }
    if no_answer > 0 {
        line.push_str(&format!(", {no_answer} sent with no answer in time{}", named(no_answer_names)));
    }
    if not_sent > 0 {
        line.push_str(&format!(", {not_sent} not sent in time{}", named(not_sent_names)));
    }
    if unresolved > 0 {
        line.push_str(&format!(", {unresolved} for devices that are gone{}", named(gone_names)));
    }
    if waiting > 0 {
        line.push_str(&format!(
            ", {waiting} waiting for approval{}: they happen only once allowed (wrath approvals)",
            named(waiting_names)
        ));
    }
    line.push('\n');
    line
}

/// The line `wrath scenes save` prints.
fn saved_line(name: &str, devices: usize) -> String {
    format!(
        "Saved {name}: {}. Bring it back with: wrath scenes activate \"{name}\"\n",
        text::count(devices, "device", "devices")
    )
}

// ---------------------------------------------------------------------------------------
// Approvals
// ---------------------------------------------------------------------------------------

fn approval_rows(list: &[PendingApproval], now: i64) -> Vec<Vec<String>> {
    list.iter()
        .map(|a| {
            vec![
                text::short_id(a),
                a.device_name.clone(),
                text::approval_change(a),
                a.requested_by.clone(),
                text::time_until(now, a.expires_ms),
            ]
        })
        .collect()
}

pub async fn approvals<W: Write>(hub: &Hub, command: Option<&ApprovalsCommand>, out: &mut W) -> Done {
    let list = hub
        .client
        .list_approvals()
        .await
        .map_err(|e| hub.problem(&e))?
        .approvals;
    let Some(command) = command else {
        if hub.json {
            return json_out(out, &json!({ "approvals": list }));
        }
        if list.is_empty() {
            return print(out, "Nothing is waiting for approval.\n");
        }
        return print(
            out,
            &text::table(
                &["Id", "Device", "Change", "Requested by", "Expires"],
                &approval_rows(&list, now_ms()),
            ),
        );
    };
    let (id, allow, reason) = match command {
        ApprovalsCommand::Allow { id } => (id, true, None),
        ApprovalsCommand::Deny { id, reason } => (id, false, reason.clone()),
    };
    let wanted = id.trim().to_ascii_lowercase();
    let found: Vec<&PendingApproval> = list
        .iter()
        .filter(|a| {
            let full = a.id.to_string();
            !wanted.is_empty() && (full.starts_with(&wanted) || full.ends_with(&wanted))
        })
        .collect();
    let pending = match found.as_slice() {
        [one] => *one,
        [] => {
            return Err(Problem::not_found(
                "unknown_approval",
                format!(
                    "No approval {id} is waiting. It may have been answered or expired; run \
                     `wrath approvals` to see what is."
                ),
            ))
        }
        _ => {
            return Err(Problem::usage(
                "ambiguous_approval",
                format!("More than one approval starts with {id}. Type more of its id."),
            ))
        }
    };
    if allow && pending.change.is_none() {
        return Err(Problem::failed(
            "change_unknown",
            format!(
                "The hub can't say exactly what approval {} would change, so it can't be allowed \
                 from here. Deny it with `wrath approvals deny {}`.",
                text::short_id(pending),
                text::short_id(pending)
            ),
        ));
    }
    hub.client
        .answer_approval(pending, allow, reason)
        .await
        .map_err(|e| hub.problem(&e))?;
    let decision = if allow { "allowed" } else { "denied" };
    if hub.json {
        return json_out(
            out,
            &json!({ "ok": true, "decision": decision, "approval": pending }),
        );
    }
    print(
        out,
        &format!(
            "{}: {} on {}, requested by {}\n",
            text::capitalize(decision),
            text::approval_change(pending),
            pending.device_name,
            pending.requested_by
        ),
    )
}

// ---------------------------------------------------------------------------------------
// Live activity
// ---------------------------------------------------------------------------------------

/// When something started, by the home's wall clock: the time of day when it was today
/// (`14:32`), else the day too (`4 Dec 14:32`).
fn since_words(at: DateTime<Utc>, now: DateTime<Utc>, home: Option<&crate::home_time::HomeTime>) -> String {
    let local = |when: DateTime<Utc>| match home {
        Some(home) => home.local(when),
        None => when.with_timezone(&Local).naive_local(),
    };
    let (at, now) = (local(at), local(now));
    if at.date() == now.date() {
        at.format("%H:%M").to_string()
    } else {
        at.format("%-d %b %H:%M").to_string()
    }
}

/// `at` as the home's wall clock reads it (this computer's when the hub does not say).
fn clock(at: DateTime<Utc>, home: Option<&crate::home_time::HomeTime>) -> String {
    match home {
        Some(home) => home.local(at).format("%H:%M:%S").to_string(),
        None => at.with_timezone(&Local).format("%H:%M:%S").to_string(),
    }
}

/// Who a principal is, in words: the hub's owner, a routine, or the name its id ends with
/// (`/principals/alex` is Alex).
fn who(principal: &str) -> String {
    match principal {
        "/principals/root" => "Hub owner".to_owned(),
        "/adapters/flow" => "a routine".to_owned(),
        other => {
            let leaf = other.rsplit('/').next().unwrap_or(other);
            let words: Vec<String> = leaf
                .split(['-', '_', '.'])
                .filter(|part| !part.is_empty())
                .map(|part| {
                    let mut chars = part.chars();
                    chars.next().map_or_else(String::new, |first| first.to_uppercase().chain(chars).collect())
                })
                .collect();
            if words.is_empty() { "someone".to_owned() } else { words.join(" ") }
        }
    }
}

/// The change a routine says it asks for (`routine.asks@1`): its correlation id, and who asked
/// in the words `wrath approvals` uses (`Routine Lock at night`). `None` for a scene, which a
/// person activated and so asked for, or for anything else.
fn routine_that_asked(payload: &Value) -> Option<(String, String)> {
    let correlation = payload.get("correlation_id")?.as_str()?.to_owned();
    let name = payload.get("routine_name")?.as_str()?.trim();
    (!name.is_empty()).then(|| (correlation, format!("Routine {name}")))
}

/// The room `wrath watch --room` follows: a room by name, or "No room" for the devices in no
/// room, as `wrath devices --room` reads it.
#[derive(Debug, Clone, PartialEq, Eq)]
enum WatchRoom {
    Named(String),
    NoRoom,
}

impl WatchRoom {
    /// Whether a device in `room` (`None` for no room) is followed.
    fn admits(&self, room: Option<&str>) -> bool {
        match self {
            Self::Named(name) => room == Some(name.as_str()),
            Self::NoRoom => room.is_none(),
        }
    }
}

fn watch_room(rooms: &[wrath_protocol::Room], query: &str) -> Result<WatchRoom, Problem> {
    if find::normalize(query) == find::normalize(crate::rooms::NO_ROOM) {
        return Ok(WatchRoom::NoRoom);
    }
    Ok(WatchRoom::Named(crate::rooms::pick_room(rooms, query)?.name.clone()))
}

pub async fn watch<W: Write, E: Write>(hub: &Hub, args: &HomeWatchArgs, out: &mut W, err: &mut E) -> Done {
    let mut known: BTreeMap<String, Device> = hub
        .devices()
        .await?
        .into_iter()
        .map(|d| (d.path.as_str().to_owned(), d))
        .collect();
    let room = match &args.room {
        Some(room) => {
            let rooms = hub.client.list_rooms().await.map_err(|e| hub.problem(&e))?.rooms;
            Some(watch_room(&rooms, room)?)
        }
        None => None,
    };
    let query = EventStreamQuery {
        path_glob: Some("/**".to_owned()),
        schema: Some("*".to_owned()),
        delivery: Some("latest".to_owned()),
        capacity: None,
        include_retained: Some(false),
    };
    let home = crate::home_time::fetch(&hub.client).await;
    let mut stream = hub.client.watch_events(&query).await.map_err(|e| hub.problem(&e))?;
    let mut lines = 0usize;
    // Changes waiting for approval, by correlation id: their approval, device and who asked.
    let mut waiting: BTreeMap<String, (uuid::Uuid, String, String)> = BTreeMap::new();
    // Those already waiting when the watch started, by approval id, so their answer still says
    // which device and who asked. A token that may not read approvals has none.
    let mut earlier: BTreeMap<uuid::Uuid, (String, String)> = hub
        .client
        .list_approvals()
        .await
        .map(|list| {
            list.approvals
                .into_iter()
                .map(|approval| {
                    let device = known
                        .get(approval.device_path.as_str())
                        .map_or(approval.device_name, |d| d.name.clone());
                    (approval.id, (device, approval.requested_by))
                })
                .collect()
        })
        .unwrap_or_default();
    // Which routine asked for a change, by correlation id, said just before it is asked.
    let mut routine_asks: BTreeMap<String, String> = BTreeMap::new();
    while let Some(message) = stream.next_message().await {
        let frame = match message.map_err(|e| hub.problem(&e))? {
            SseMessage::Control(StreamControl::Connected { .. }) => {
                if !hub.json {
                    let _ = writeln!(err, "Watching activity at {}. Press Ctrl-C to stop.", hub.conn.url);
                }
                continue;
            }
            SseMessage::Control(StreamControl::Lagged { .. }) => {
                if !hub.json {
                    let _ = writeln!(err, "Some activity arrived too fast to show and was skipped.");
                }
                continue;
            }
            SseMessage::Control(StreamControl::Revoked { .. }) => {
                return Err(hub.problem(&ClientError::StreamRevoked { reason: String::new() }));
            }
            SseMessage::Control(StreamControl::Heartbeat { .. } | StreamControl::DevicePolicyChanged { .. }) => continue,
            SseMessage::Event(frame) => frame,
        };
        let event = frame.event;
        let time = event.timestamp;
        let path = event.path.as_str().to_owned();
        let schema = event.schema.as_str().to_owned();

        // Who asked for a change a person (not a routine) asked for, by the name their access was
        // given: the hub's approvals list says it, where the event only has the id.
        let asker_name: Option<String> = match (schema == "grant.ask@1")
            .then(|| serde_json::from_value::<GrantAskPayload>(event.payload.clone()).ok())
            .flatten()
        {
            Some(ask)
                if !routine_asks.contains_key(&ask.correlation_id.to_string())
                    && ask.principal.as_str() != "/principals/root" =>
            {
                hub.client.list_approvals().await.ok().and_then(|list| {
                    list.approvals.into_iter().find(|approval| approval.id == ask.approval_id).map(|approval| approval.requested_by)
                })
            }
            _ => None,
        };
        let line: Option<(Value, String)> = if schema == "routine.asks@1" {
            if let Some((correlation, words)) = routine_that_asked(&event.payload) {
                if routine_asks.len() >= 1_024 {
                    routine_asks.pop_first();
                }
                routine_asks.insert(correlation, words);
            }
            None
        } else if schema == "grant.ask@1" {
            serde_json::from_value::<GrantAskPayload>(event.payload.clone()).ok().map(|ask| {
                let device = known
                    .get(ask.path.as_str())
                    .map(|d| d.name.clone())
                    .unwrap_or_else(|| ask.path.as_str().rsplit('/').next().unwrap_or("").replace('-', " "));
                let short = text::short_approval_id(&ask.approval_id);
                let asked_by = routine_asks
                    .remove(&ask.correlation_id.to_string())
                    .or_else(|| asker_name.clone())
                    .unwrap_or_else(|| who(ask.principal.as_str()));
                if waiting.len() >= 1_024 {
                    waiting.pop_first();
                }
                waiting.insert(ask.correlation_id.to_string(), (ask.approval_id, device.clone(), asked_by.clone()));
                (
                    json!({ "type": "approval", "time": time, "approval_id": ask.approval_id, "device": device, "asked_by": asked_by }),
                    format!(
                        "{}  Needs approval  A change to {device} asked by {asked_by} is waiting: wrath approvals allow {short}",
                        clock(time, home.as_ref())
                    ),
                )
            })
        } else if schema == "grant.approved@1" || schema == "grant.denied@1" {
            // Who allowed or denied a change, and when: the hub records both.
            let payload = &event.payload;
            let correlation = payload.get("correlation_id").and_then(Value::as_str).unwrap_or_default();
            let (approval_id, device, asked_by) = waiting.remove(correlation).unwrap_or_else(|| {
                let id = payload
                    .get("approval_id")
                    .and_then(Value::as_str)
                    .and_then(|raw| raw.parse().ok())
                    .unwrap_or_default();
                let asked = payload.get("requested_by").and_then(Value::as_str).map_or_else(|| "someone".to_owned(), who);
                match earlier.remove(&id) {
                    Some((device, asked_by)) => (id, device, asked_by),
                    None => (id, "a device".to_owned(), asked),
                }
            });
            let answered_by = payload.get("approved_by").and_then(Value::as_str).map_or_else(|| "someone".to_owned(), who);
            let allowed = schema == "grant.approved@1";
            let (word, verb) = if allowed { ("Allowed", "allowed") } else { ("Denied", "denied") };
            Some((
                json!({
                    "type": "approval_answer",
                    "time": time,
                    "approval_id": approval_id,
                    "device": device,
                    "allowed": allowed,
                    "asked_by": asked_by,
                    "answered_by": answered_by,
                }),
                format!(
                    "{}  {word}  The change to {device} asked by {asked_by} was {verb} by {answered_by}",
                    clock(time, home.as_ref())
                ),
            ))
        } else if schema == "request.rejected@1" {
            // A change that waited for approval and was never answered: it did not happen.
            let payload = &event.payload;
            let correlation = payload.get("correlation_id").and_then(Value::as_str).unwrap_or_default();
            let timed_out = payload.pointer("/reason/code").and_then(Value::as_str) == Some("timeout");
            match waiting.remove(correlation) {
                Some((approval_id, device, asked_by)) if timed_out => Some((
                    json!({ "type": "approval_expired", "time": time, "approval_id": approval_id, "device": device, "asked_by": asked_by }),
                    format!(
                        "{}  Expired  No one allowed the change to {device} asked by {asked_by} in time, so it did not happen",
                        clock(time, home.as_ref())
                    ),
                )),
                _ => None,
            }
        } else if schema == "scene.run@1" {
            // A scene whose device refused a setting: which, and why.
            let payload = &event.payload;
            let name = payload.get("scene_name").and_then(Value::as_str).unwrap_or("A scene").to_owned();
            let devices: Vec<Device> = known.values().cloned().collect();
            let paths: Vec<Value> = payload
                .get("refused")
                .and_then(Value::as_array)
                .map(|all| all.iter().filter_map(|item| item.get("path").cloned()).collect())
                .unwrap_or_default();
            let refused = refused_with_reasons(&devices, payload.get("refused").unwrap_or(&Value::Null), &Value::Array(paths));
            Some((
                json!({ "type": "scene", "time": time, "scene": { "id": payload.get("scene_id"), "name": name }, "refused": refused }),
                format!("{}  Scene  {name}: refused {}", clock(time, home.as_ref()), refused.join("; ")),
            ))
        } else if schema == "routine.run@1" {
            // A routine that did not run as planned: missed, late, or a step not done.
            let payload = &event.payload;
            let name = payload.get("routine_name").and_then(Value::as_str).unwrap_or("A routine").to_owned();
            let summary = payload.get("summary").and_then(Value::as_str).unwrap_or_default().to_owned();
            Some((
                json!({ "type": "routine", "time": time, "routine": { "id": payload.get("routine_id"), "name": name }, "outcome": payload.get("outcome"), "summary": summary }),
                format!("{}  Routine  {name}: {summary}", clock(time, home.as_ref())),
            ))
        } else if schema == "integration.status@1" {
            serde_json::from_value::<IntegrationStatus>(event.payload.clone()).ok().map(|status| {
                let detail = text::integration_detail(&status, now_ms());
                let state = text::integration_state(status.state);
                let words = if detail.is_empty() { state.to_owned() } else { format!("{state}, {detail}") };
                (
                    json!({ "type": "integration", "time": time, "integration": status }),
                    format!("{}  Integration  {}: {words}", clock(time, home.as_ref()), status.name),
                )
            })
        } else if matches!(event.kind, EventKind::Fact)
            && (known.contains_key(&path)
                || !["/system/", "/adapters/", "/principals/"]
                    .iter()
                    .any(|prefix| path.starts_with(prefix)))
        {
            // A device's state changed (or a new device appeared): reread the hub's own words
            // for it and show the line only when they changed. Only this device's words are
            // taken: another device's change is shown when its own report arrives, never
            // absorbed silently here.
            let fresh = hub.devices().await?;
            let mut changed = None;
            for device in fresh {
                let key = device.path.as_str().to_owned();
                if key != path {
                    continue;
                }
                let before = known.get(&key).map(|d| d.summary.clone());
                if before.as_deref() != Some(device.summary.as_str()) {
                    changed = Some((device.clone(), before.is_none()));
                }
                known.insert(key, device);
            }
            changed.map(|(device, added)| {
                let summary = device_summary(&device, hub.unit);
                let summary = if added { format!("Added: {summary}") } else { summary };
                (
                    json!({
                        "type": "device",
                        "time": time,
                        "device": { "id": device.id, "name": device.name, "room": device.room },
                        "summary": device.summary,
                        "state": device.state,
                    }),
                    format!("{}  {}  {}  {summary}", clock(time, home.as_ref()), crate::rooms::room_label(&device), device.name),
                )
            })
        } else {
            None
        };

        let Some((value, human)) = line else { continue };
        if let Some(room) = &room {
            // Only device changes have a room; the rest is not about this room.
            let Some(device) = value.get("device") else { continue };
            if !room.admits(device.get("room").and_then(Value::as_str)) {
                continue;
            }
        }
        if hub.json {
            write_ndjson(out, &value).map_err(io)?;
        } else {
            print(out, &format!("{}\n", sanitize_terminal(&human)))?;
            out.flush().map_err(io)?;
        }
        lines += 1;
        if args.limit.is_some_and(|limit| lines >= limit) {
            break;
        }
    }
    Ok(())
}

/// `wrath scenes remove`: deletes the scene, so its name can be used again.
async fn remove_scene<W: Write>(hub: &Hub, chosen: &Value, out: &mut W) -> Done {
    let id = chosen.get("id").and_then(Value::as_str).unwrap_or_default().to_owned();
    let name = display_name(chosen);
    manage(hub, SCENE_REMOVE, json!({ "id": id }), "Scenes").await?;
    if hub.json {
        return json_out(out, &json!({ "ok": true, "scene": { "id": id, "name": name } }));
    }
    print(out, &format!("Removed the scene {}.\n", sanitize_terminal(&name)))
}

async fn rename_scene<W: Write>(hub: &Hub, scenes: &[Value], chosen: &Value, to: &str, out: &mut W) -> Done {
    let id = chosen.get("id").and_then(Value::as_str).unwrap_or_default().to_owned();
    let old = display_name(chosen);
    let new = to.trim();
    check_scene_name(scenes, new, Some(id.as_str()))?;
    manage(hub, SCENE_RENAME, json!({ "id": id, "name": new }), "Scenes").await?;
    if hub.json {
        return json_out(out, &json!({ "ok": true, "scene": { "id": id, "name": new, "previous_name": old } }));
    }
    print(
        out,
        &format!("Renamed {old} to {new}. Its settings are unchanged.{}\n", crate::rooms::spaces_note(to, new)),
    )
}

/// The first `scene-<n>` id no scene has, the way the app picks one.
fn free_scene_id(scenes: &[Value]) -> String {
    let taken: Vec<&str> = scenes.iter().filter_map(|s| s.get("id").and_then(Value::as_str)).collect();
    (1..)
        .map(|n| format!("scene-{n}"))
        .find(|id| !taken.contains(&id.as_str()))
        .expect("an unused number exists")
}

/// A name as it is stored, on one line: a tab, a line break or another control character
/// kept in an older name is shown escaped (`\t`, `\n`), never folded into a space.
fn shown_exactly(name: &str) -> String {
    let mut out = String::with_capacity(name.len());
    for c in name.chars() {
        match c {
            '\t' => out.push_str("\\t"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            c if c.is_control() => out.push_str(&format!("\\u{{{:x}}}", u32::from(c))),
            c => out.push(c),
        }
    }
    out
}

/// Checks a scene name: not empty, not too long, not taken by another scene.
fn check_scene_name(scenes: &[Value], name: &str, except_id: Option<&str>) -> Result<(), Problem> {
    if name.chars().any(char::is_control) {
        return Err(Problem::usage(
            "invalid_name",
            "Use a scene name on one line, without tabs or line breaks.",
        ));
    }
    if name.chars().all(wrath_routines::rooms::is_invisible) {
        return Err(Problem::usage("empty_name", "Give the scene a name, for example: \"Film night\"."));
    }
    if wrath_routines::same_name::visible_len(name) > wrath_routines::rooms::MAX_NAME_CHARS {
        return Err(Problem::usage(
            "name_too_long",
            format!("Use a scene name of {} characters or fewer.", wrath_routines::rooms::MAX_NAME_CHARS),
        ));
    }
    let taken = scenes.iter().find(|s| {
        s.get("id").and_then(Value::as_str) != except_id && find::normalize(&display_name(s)) == find::normalize(name)
    });
    if let Some(other) = taken {
        return Err(Problem::usage(
            "name_taken",
            format!("There is already a scene called {}. Choose another name.", display_name(other)),
        ));
    }
    Ok(())
}

/// One device as a scene sees it: what it reports and what it takes.
#[derive(Debug, Clone)]
struct SceneRow {
    device: Device,
    emitted: Vec<String>,
    accepted: Vec<String>,
}

/// What a scene keeps, before it is captured.
#[derive(Debug, Clone, Default, PartialEq)]
struct ScenePlan {
    /// The kinds of setting to keep, the most common first.
    kinds: Vec<String>,
    /// The devices, by path, that can be kept.
    keepable: Vec<String>,
    /// Devices left out before the capture, by name, with why.
    left_out: Vec<(String, String)>,
    /// Devices that only report readings, which no scene can set back.
    readings_only: usize,
}

/// States a device reports only as a repeat of another it also reports; kept once, as the other.
const REPEATED_STATES: &[&str] = &["helper.boolean@1"];

/// Why a timer is left out of a scene.
const LEFT_OUT_TIMER: &str = "a timer can't be put back where it was";

/// Why a device is left out when a scene would name too many kinds of setting.
const LEFT_OUT_TOO_MANY_KINDS: &str = "a scene can keep at most 8 kinds of setting";

/// What a scene can keep of each device: the states it both reports and takes back, so the
/// scene can send back exactly what it saw. A device whose state cannot be put back is left out
/// and said so: a timer by name, readings (sensors, meters) as a count.
fn scene_plan(rows: &[SceneRow]) -> ScenePlan {
    let mut plan = ScenePlan::default();
    let mut per_device: Vec<(&SceneRow, Vec<&str>)> = Vec::new();
    for row in rows {
        let kinds: Vec<&str> = row
            .emitted
            .iter()
            .map(String::as_str)
            .filter(|schema| row.accepted.iter().any(|a| a == schema))
            .filter(|schema| !REPEATED_STATES.contains(schema))
            .filter(|schema| *schema != "name@1")
            .collect();
        if kinds.is_empty() {
            if row.emitted.iter().any(|s| s == "helper.timer@1") {
                plan.left_out.push((row.device.name.clone(), LEFT_OUT_TIMER.to_owned()));
            } else {
                plan.readings_only += 1;
            }
            continue;
        }
        per_device.push((row, kinds));
    }
    let mut counts: BTreeMap<&str, usize> = BTreeMap::new();
    for (_, kinds) in &per_device {
        for kind in kinds {
            *counts.entry(kind).or_default() += 1;
        }
    }
    let mut kinds: Vec<(&str, usize)> = counts.into_iter().collect();
    kinds.sort_by(|a, b| b.1.cmp(&a.1).then(a.0.cmp(b.0)));
    plan.kinds = kinds.into_iter().take(MAX_SCENE_KINDS).map(|(k, _)| k.to_owned()).collect();
    for (row, kinds) in per_device {
        if kinds.iter().any(|kind| plan.kinds.iter().any(|k| k == kind)) {
            plan.keepable.push(row.device.path.as_str().to_owned());
        } else {
            plan.left_out.push((row.device.name.clone(), LEFT_OUT_TOO_MANY_KINDS.to_owned()));
        }
    }
    plan
}

/// What a saved scene left out, one line each: what was left out before the capture, what the
/// hub left out (with its reason), devices that could be kept but have not reported a state,
/// settings this access may not set, and how many devices only report readings.
fn left_out_lines(plan: &ScenePlan, kept: &[&str], capture: &Value, devices: &[Device]) -> Vec<String> {
    let name = |path: &str| {
        devices
            .iter()
            .find(|d| d.path.as_str() == path)
            .map(|d| d.name.clone())
            .unwrap_or_else(|| path.rsplit('/').next().unwrap_or(path).to_owned())
    };
    let mut lines: Vec<String> = plan
        .left_out
        .iter()
        .map(|(device, why)| format!("{device}: {why}"))
        .collect();
    let hub_left_out: Vec<(String, String)> = capture
        .get("left_out")
        .and_then(Value::as_array)
        .map(|list| {
            list.iter()
                .filter_map(|item| {
                    Some((
                        item.get("path")?.as_str()?.to_owned(),
                        item.get("reason")?.as_str()?.to_owned(),
                    ))
                })
                .collect()
        })
        .unwrap_or_default();
    for (path, why) in &hub_left_out {
        lines.push(format!("{}: {why}", name(path)));
    }
    for path in &plan.keepable {
        if !kept.contains(&path.as_str()) && !hub_left_out.iter().any(|(p, _)| p == path) {
            lines.push(format!("{}: it has not reported its state yet", name(path)));
        }
    }
    let not_allowed = capture.get("not_allowed").and_then(Value::as_u64).unwrap_or(0);
    if not_allowed > 0 {
        let what = if not_allowed == 1 { "setting" } else { "settings" };
        lines.push(format!("{not_allowed} {what} this access may not set"));
    }
    if plan.readings_only > 0 {
        let verb = if plan.readings_only == 1 { "reports" } else { "report" };
        lines.push(format!(
            "{} that only {verb} readings",
            text::count(plan.readings_only, "device", "devices")
        ));
    }
    lines.into_iter().map(|line| sanitize_terminal(&line)).collect()
}

/// The most kinds of setting one scene capture may name.
const MAX_SCENE_KINDS: usize = 8;

/// Plan settings through the same capability checks and wire units as direct control.
fn scene_entries(
    settings: &[String],
    devices: &[Device],
    rows: &[SceneRow],
    rooms: &[wrath_protocol::Room],
) -> Result<Vec<Value>, Problem> {
    let accepted = |device: &Device| {
        rows.iter().find(|row| row.device.id == device.id)
            .map(|row| row.accepted.as_slice()).unwrap_or_default()
    };
    let mut entries = Vec::new();
    for setting in settings {
        let invalid = || Problem::usage(
            "invalid_setting",
            "Use --set \"Device or room=action\" with on, off, brightness:10, color-temp:2700 or color:orange.",
        );
        let (target, value) = setting.split_once('=').ok_or_else(invalid)?;
        let target = target.trim();
        if target.is_empty() {
            return Err(invalid());
        }
        let value = value.trim().to_ascii_lowercase();
        let action = match value.as_str() {
            "on" => Action::On,
            "off" => Action::Off,
            _ => match value.split_once(':') {
                Some((key @ ("brightness" | "color-temp" | "color"), arg)) => set_action(key, arg.trim(), target)?,
                _ => return Err(invalid()),
            },
        };
        let plan = |device: &Device| {
            let command = control::plan(device, accepted(device), action.clone())?;
            Ok::<_, control::CannotDo>(json!({
                "target_path": device.path, "schema": command.schema, "payload": command.payload,
            }))
        };
        // Only an exact room name expands a single target into several devices.
        if rooms.iter().any(|r| find::normalize(&r.name) == find::normalize(target)) {
            let room = crate::rooms::pick_room(rooms, target)?;
            let before = entries.len();
            for device in devices.iter().filter(|d| d.room_id.as_ref() == Some(&room.id)
                && matches!(d.kind, DeviceKind::Light | DeviceKind::Switch))
            {
                if let Ok(entry) = plan(device) {
                    entries.push(entry);
                }
            }
            if entries.len() == before {
                return Err(Problem::usage("nothing_to_save", format!(
                    "No light or switch in {} can take that setting. Check the action and value.", room.name
                )));
            }
        } else {
            let found = find::find_device(devices, target)
                .for_action(&action, |device| accepted(device).to_vec())
                .map_err(|e| Problem::failed("not_supported", e.0))?;
            let device = pick_device(found, target, "scenes save")?;
            entries.push(plan(device).map_err(|e| Problem::usage("invalid_setting", e.0))?);
        }
    }
    Ok(entries)
}

async fn save_scene<W: Write>(
    hub: &Hub,
    scenes: &[Value],
    mut devices: Vec<Device>,
    typed: &str,
    settings: &[String],
    room_names: &[String],
    out: &mut W,
) -> Done {
    let name = typed.trim();
    check_scene_name(scenes, name, None)?;
    let rooms = if settings.is_empty() && room_names.is_empty() {
        Vec::new()
    } else {
        hub.client.list_rooms().await.map_err(|e| hub.problem(&e))?.rooms
    };
    if !room_names.is_empty() {
        let ids = room_names.iter().map(|name| crate::rooms::pick_room(&rooms, name).map(|r| &r.id))
            .collect::<Result<Vec<_>, _>>()?;
        devices.retain(|d| d.room_id.as_ref().is_some_and(|id| ids.contains(&id)));
    }
    let paths = hub.client.list_paths().await.map_err(|e| hub.problem(&e))?.paths;
    let rows: Vec<SceneRow> = devices
        .iter()
        .filter_map(|device| {
            let record = paths.iter().find(|record| record.thing_id.id == device.id)?;
            let names = |list: &[SchemaName]| list.iter().map(|s| s.as_str().to_owned()).collect();
            Some(SceneRow {
                device: device.clone(),
                emitted: names(&record.schemas_emitted),
                accepted: names(&record.schemas_accepted),
            })
        })
        .collect();
    let id = free_scene_id(scenes);
    let mut request = json!({"id": id, "name": name});
    let plan = if settings.is_empty() {
        let plan = scene_plan(&rows);
        if plan.kinds.is_empty() {
            return Err(Problem::failed(
                "nothing_to_save",
                "There are no device settings to save here. Add a light or switch first.",
            ));
        }
        request["schemas"] = plan.kinds.iter().map(|k| json!({"kind":"exact", "value": k})).collect();
        if !room_names.is_empty() {
            request["paths"] = json!(plan.keepable);
        }
        plan
    } else {
        request["entries"] = Value::Array(scene_entries(settings, &devices, &rows, &rooms)?);
        ScenePlan::default()
    };
    let result = manage(hub, SCENE_CAPTURE, request, "Scenes").await?;
    // The answer counts settings; the saved scene says which devices they belong to.
    let saved: Vec<String> = result
        .get("scene")
        .and_then(|scene| scene.get("entries"))
        .and_then(Value::as_array)
        .map(|entries| {
            entries
                .iter()
                .filter_map(|entry| entry.get("target_path").and_then(Value::as_str))
                .map(str::to_owned)
                .collect::<std::collections::BTreeSet<_>>()
                .into_iter()
                .collect()
        })
        .unwrap_or_default();
    let kept: Vec<&str> = saved.iter().map(String::as_str).collect();
    let device_count = kept.len();
    let left_out = left_out_lines(&plan, &kept, &result, &devices);
    if hub.json {
        return json_out(
            out,
            &json!({
                "ok": true,
                "scene": { "id": id, "name": name },
                "devices": device_count,
                "left_out": left_out,
            }),
        );
    }
    let mut text = saved_line(name, device_count);
    let note = crate::rooms::spaces_note(typed, name);
    if !note.is_empty() {
        text.push_str(note.trim_start());
        text.push('\n');
    }
    if !left_out.is_empty() {
        text.push_str("Left out:\n");
        for line in &left_out {
            text.push_str(&format!("  {line}\n"));
        }
    }
    print(out, &text)
}

#[cfg(test)]
mod tests {

    #[test]
    fn since_when_a_device_stopped_answering_is_read_on_the_home_clock() {
        use chrono::TimeZone;
        let home = crate::home_time::HomeTime { name: None, offset_minutes: 60, offsets: Vec::new() };
        let now = Utc.with_ymd_and_hms(2026, 12, 5, 15, 0, 0).unwrap();
        let today = Utc.with_ymd_and_hms(2026, 12, 5, 13, 32, 0).unwrap();
        let yesterday = Utc.with_ymd_and_hms(2026, 12, 4, 13, 32, 0).unwrap();
        assert_eq!(since_words(today, now, Some(&home)), "14:32");
        assert_eq!(since_words(yesterday, now, Some(&home)), "4 Dec 14:32");
    }
    use super::*;

    #[test]
    fn device_temperature_follows_the_display_unit_without_changing_other_readings() {
        let mut sensor = lamp("/home/hall/sensor", None);
        sensor.kind = DeviceKind::Sensor;
        sensor.summary = "Motion, 20.2 °C, 43%".into();
        sensor.state.insert("temperature_celsius".into(), json!(20.2));
        assert_eq!(device_summary(&sensor, TempUnit::default()), "Motion, 68 °F, 43%");
        assert_eq!(device_summary(&sensor, TempUnit::Celsius), "Motion, 20.2 °C, 43%");
        sensor.available = false;
        sensor.summary = "No data".into();
        assert_eq!(unavailable_words(&sensor), "No data");
        sensor.summary = "Offline".into();
        let card = inspect::device_card(&sensor, unavailable_words(&sensor).into(), TempUnit::default());
        assert!(card.contains("Offline") && card.contains("20.2"));
        assert_eq!(device_summary(&sensor, TempUnit::default()), "Offline");
    }

    fn device_named(path: &str, name: &str) -> Device {
        let mut device = lamp(path, None);
        device.name = name.to_owned();
        device
    }

    fn lamp(path: &str, room: Option<&str>) -> Device {
        serde_json::from_value(json!({
            "id": uuid::Uuid::now_v7(),
            "path": path,
            "name": "Lamp",
            "own_name": "Lamp",
            "room": room,
            "integration": "demo",
            "kind": "light",
            "available": true,
            "summary": "Off",
            "state": {},
            "capabilities": [],
        }))
        .expect("a device")
    }

    /// The status counts the rooms that have devices, and says how many devices are in none.
    #[test]
    fn set_reaches_numbers_choices_counters_and_timers_that_live_in_the_hub() {
        assert_eq!(set_action("value", "40", "Volume").unwrap(), Action::SetValue(40.0));
        assert_eq!(set_action("to", "21.5C", "Target").unwrap(), Action::SetValue(21.5));
        assert_eq!(set_action("option", "away", "House mode").unwrap(), Action::Choose("away".into()));
        assert_eq!(set_action("count", "up", "Visits").unwrap(), Action::Count(control::Count::Up));
        assert_eq!(set_action("count", "reset", "Visits").unwrap(), Action::Count(control::Count::Reset));
        assert_eq!(set_action("timer", "start", "Tea").unwrap(), Action::Timer(control::TimerCommand::Start(None)));
        assert_eq!(set_action("timer", "5m", "Tea").unwrap(), Action::Timer(control::TimerCommand::Start(Some(300.0))));
        assert_eq!(set_action("timer", "cancel", "Tea").unwrap(), Action::Timer(control::TimerCommand::Cancel));
        assert_eq!(set_action("mode", "heat", "Thermostat").unwrap(), Action::Mode(control::ThermostatMode::Heat));
        assert_eq!(set_action("mode", "Off", "Thermostat").unwrap(), Action::Mode(control::ThermostatMode::Off));
        assert!(set_action("mode", "warm", "Thermostat").unwrap_err().message.contains("heat, cool, auto or off"));
        assert_eq!(set_action("brightness", "40", "Lamp").unwrap(), Action::Set(Setting::Brightness, 40.0));
        let unknown = set_action("sparkle", "high", "Lamp").unwrap_err();
        assert!(unknown.message.contains("value, option, count or timer"), "{}", unknown.message);
        assert!(set_action("count", "sideways", "Visits").unwrap_err().message.contains("up, down"));
    }

    #[test]
    fn the_status_counts_occupied_rooms_and_devices_in_no_room() {
        let none: Vec<Device> = (0..10).map(|i| lamp(&format!("/helpers/l{i}"), None)).collect();
        assert_eq!(devices_line(&none), "10 devices, none in a room");
        let mixed = vec![
            lamp("/a", Some("Kitchen")),
            lamp("/b", Some("Kitchen")),
            lamp("/c", Some("Hall")),
            lamp("/d", None),
        ];
        assert_eq!(devices_line(&mixed), "4 devices: 3 in 2 rooms, 1 in no room");
        assert_eq!(devices_line(&mixed[..3]), "3 devices in 2 rooms");
        assert_eq!(devices_line(&mixed[..1]), "1 device in 1 room");
        assert_eq!(devices_line(&[]), "No devices yet");
    }

    /// A lamp in no room and a kitchen lamp are both "Lamp": the command says it cannot tell
    /// which and lists both, never picking one.
    #[test]
    fn a_name_two_devices_share_is_ambiguous_and_both_are_listed() {
        let devices = vec![lamp("/helpers/lamp", None), lamp("/home/kitchen/lamp", Some("Kitchen"))];
        let problem = pick_device(find::find_device(&devices, "lamp"), "lamp", "on").expect_err("ambiguous");
        let said = format!("{problem:?}");
        assert!(said.contains("ambiguous_device"), "{said}");
        // "Lamp" would name both again, so the lamp in no room is offered by its path.
        assert!(said.contains("could be /helpers/lamp, Kitchen/Lamp"), "{said}");
        let found = pick_device(find::find_device(&devices, "Kitchen/Lamp"), "Kitchen/Lamp", "on").expect("one");
        assert_eq!(found.path.as_str(), "/home/kitchen/lamp");
    }

    /// "Room/Name" is the device Name in the room Room and also a device whose own name is
    /// "Room/Name", in no room: the answer tells each as it is, never as two devices called Name.
    #[test]
    fn a_name_with_a_slash_and_a_device_in_that_room_are_each_told_as_they_are() {
        let mut in_room = lamp("/helpers/counter", Some("Room"));
        in_room.name = "Name".to_owned();
        let mut slashed = lamp("/helpers/room-name", None);
        slashed.name = "Room/Name".to_owned();
        let devices = vec![in_room, slashed];
        let problem = pick_device(find::find_device(&devices, "Room/Name"), "Room/Name", "off").expect_err("ambiguous");
        let said = problem.message;
        assert!(!said.contains("devices called Name, all in Room"), "{said}");
        assert!(said.contains("Name in Room (/helpers/counter)"), "{said}");
        assert!(said.contains("Room/Name in no room (/helpers/room-name)"), "{said}");
        assert!(said.contains("wrath off \"/helpers/counter\""), "{said}");
    }

    /// Two devices with one name, both in no room: the command lists them by path, says the
    /// path is what to type, and how to tell them apart for good.
    #[test]
    fn two_devices_with_one_name_in_no_room_are_told_apart_by_path_with_how() {
        let devices = vec![lamp("/helpers/hallway", None), lamp("/shelly/hallway/switch/0", None)];
        let problem = pick_device(find::find_device(&devices, "lamp"), "lamp", "on").expect_err("ambiguous");
        let said = format!("{problem:?}");
        assert!(said.contains("/helpers/hallway, /shelly/hallway/switch/0"), "{said}");
        assert!(said.contains("in no room"), "{said}");
        assert!(said.contains("its path"), "{said}");
        assert!(said.contains("wrath devices rename") || said.contains("wrath devices move"), "{said}");
    }

    /// An empty room says so; a hub with no devices at all says how to add some.
    #[test]
    fn an_empty_room_is_not_an_empty_home() {
        assert_eq!(no_devices_message(Some("Loft")), "No devices in Loft.\n");
        assert!(no_devices_message(None).starts_with("No devices yet."));
    }

    /// Two switches that live in the hub, each kept as an on/off switch and as a helper.
    fn two_switches() -> Value {
        json!({
            "id": "scene-evening",
            "name": "Evening",
            "entries": [
                { "target_path": "/helpers/porch-light", "schema": "switch@1", "payload": { "on": true } },
                { "target_path": "/helpers/porch-light", "schema": "helper.boolean@1", "payload": { "on": true } },
                { "target_path": "/helpers/guest-mode", "schema": "switch@1", "payload": { "on": false } },
                { "target_path": "/helpers/guest-mode", "schema": "helper.boolean@1", "payload": { "on": false } }
            ]
        })
    }

    #[test]
    fn a_scene_counts_the_devices_it_sets_not_its_settings() {
        assert_eq!(scene_devices(&two_switches()), 2);
        assert_eq!(scene_devices(&json!({ "entries": [] })), 0);
        assert_eq!(scene_devices(&json!({})), 0);
        assert_eq!(
            saved_line("Evening", scene_devices(&two_switches())),
            "Saved Evening: 2 devices. Bring it back with: wrath scenes activate \"Evening\"\n"
        );
        assert_eq!(
            saved_line("Porch", 1),
            "Saved Porch: 1 device. Bring it back with: wrath scenes activate \"Porch\"\n"
        );
    }

    #[test]
    fn activating_a_scene_says_devices_when_all_went_through_and_settings_when_some_did_not() {
        assert_eq!(
            activated_line("Evening", 2, &SceneOutcome { requested: 4, confirmed: 4, rejected: 0, unresolved: 0, no_answer: 0, not_sent: 0, ..SceneOutcome::default() }),
            "Activated Evening: 2 devices set\n"
        );
        // Only part of it went through: which settings were refused is per setting.
        assert_eq!(
            activated_line("Evening", 2, &SceneOutcome { requested: 4, confirmed: 3, rejected: 1, unresolved: 0, no_answer: 0, not_sent: 0, ..SceneOutcome::default() }),
            "Activated Evening: 3 of 4 settings applied, 1 refused\n"
        );
        assert_eq!(
            activated_line("Evening", 2, &SceneOutcome { requested: 2, confirmed: 2, rejected: 0, unresolved: 2, no_answer: 0, not_sent: 0, ..SceneOutcome::default() }),
            "Activated Evening: 2 of 4 settings applied, 2 for devices that are gone\n"
        );
        // A device that took the setting but answered late is not counted as refusing it.
        assert_eq!(
            activated_line(
                "Evening",
                3,
                &SceneOutcome { requested: 3, confirmed: 1, rejected: 0, unresolved: 0, no_answer: 1, not_sent: 1, ..SceneOutcome::default() }
            ),
            "Activated Evening: 1 of 3 settings applied, 1 sent with no answer in time, 1 not sent in time\n"
        );
    }

    #[test]
    fn watching_no_room_follows_the_devices_in_no_room() {
        let none = watch_room(&[], "no room").expect("No room is a place to watch, as in wrath devices");
        assert!(none.admits(None));
        assert!(!none.admits(Some("Kitchen")));
        let missing = watch_room(&[], "Attic").expect_err("an unknown room");
        assert!(format!("{missing:?}").contains("unknown_room"));
    }

    #[test]
    fn a_skipped_routine_says_which_hours_days_or_state_it_waits_for() {
        let time = |predicate: Value| json!({ "kind": "time", "predicate": predicate });
        assert_eq!(
            condition_words(&time(json!({"op": "time_of_day", "hour": 22, "minute": 0, "end_hour": 6, "end_minute": 30})), &[], TempUnit::default()),
            "it's between 10:00 PM and 6:30 AM"
        );
        assert_eq!(
            condition_words(&time(json!({"op": "time_of_day", "hour": 7, "minute": 15})), &[], TempUnit::default()),
            "it's 7:15 AM"
        );
        assert_eq!(
            condition_words(&time(json!({"op": "day_of_week", "days": ["mon", "sat"]})), &[], TempUnit::default()),
            "it's Monday or Saturday"
        );
        assert_eq!(
            condition_words(&time(json!({"op": "day_of_week", "days": ["mon", "tue", "wed"]})), &[], TempUnit::default()),
            "it's Monday, Tuesday or Wednesday"
        );
        let devices = vec![device_named("/home/hall/sensor", "Hall sensor")];
        let state = json!({"kind": "state", "path": "/home/hall/sensor",
            "predicate": {"op": "greater_than", "pointer": "percent", "threshold": 40.0}});
        assert_eq!(condition_words(&state, &devices, TempUnit::default()), "Hall sensor's percent is above 40");
        let state = json!({"kind": "state", "path": "/home/hall/sensor",
            "predicate": {"op": "field_equals", "pointer": "mode", "value": "away"}});
        assert_eq!(condition_words(&state, &devices, TempUnit::default()), "Hall sensor's mode is away");
    }

    fn protected(kind: &str, name: &str, state: Value) -> Device {
        let mut device = lamp("/home/thing", None);
        device.name = name.to_owned();
        device.kind = serde_json::from_value(json!(kind)).expect("a kind");
        device.state = state.as_object().cloned().unwrap_or_default();
        device
    }

    #[test]
    fn locks_garage_doors_and_alarms_are_confirmed_even_without_a_policy() {
        assert!(needs_confirmation(&protected("lock", "Front Door", json!({})), None));
        assert!(needs_confirmation(&protected("garage_door", "Garage", json!({})), None));
        assert!(needs_confirmation(&protected("alarm", "Alarm", json!({})), None));
        assert!(!needs_confirmation(&protected("cover", "Blinds", json!({})), None));
        assert!(!needs_confirmation(&lamp("/home/lamp", None), None));
    }

    #[test]
    fn a_scene_says_which_settings_wait_for_approval() {
        let outcome = SceneOutcome {
            requested: 3,
            confirmed: 3,
            waiting: 2,
            waiting_names: vec!["Front Door Lock".to_owned(), "Garage Door".to_owned()],
            ..SceneOutcome::default()
        };
        assert_eq!(
            activated_line("Welcome", 5, &outcome),
            "Activated Welcome: 3 of 3 settings applied, 2 waiting for approval (Front Door Lock, Garage Door): they happen only once allowed (wrath approvals)\n"
        );
    }

    #[test]
    fn a_short_approval_id_is_its_random_end_so_two_made_together_differ() {
        let first: uuid::Uuid = "01a24845-e881-770c-9f75-6732e2846493".parse().unwrap();
        let second: uuid::Uuid = "01a24845-e8f2-7a1c-8e2d-0b9d11c0ffee".parse().unwrap();
        assert_eq!(text::short_approval_id(&first), "e2846493");
        assert_ne!(text::short_approval_id(&first), text::short_approval_id(&second));
        assert_eq!(who("/principals/root"), "Hub owner");
        assert_eq!(who("/principals/alex"), "Alex");
        assert_eq!(who("/adapters/flow"), "a routine");
    }

    #[test]
    fn a_change_a_routine_asks_for_is_said_to_be_asked_by_that_routine() {
        let asked = json!({ "correlation_id": "01a24845-e881-770c-9f75-6732e2846493", "routine_name": "Lock at night" });
        assert_eq!(
            routine_that_asked(&asked),
            Some(("01a24845-e881-770c-9f75-6732e2846493".to_owned(), "Routine Lock at night".to_owned()))
        );
        // A scene is activated by a person, who is the one that asked.
        let scene = json!({ "correlation_id": "01a24845-e881-770c-9f75-6732e2846493", "scene_name": "Night" });
        assert_eq!(routine_that_asked(&scene), None);
        assert_eq!(routine_that_asked(&json!({ "routine_name": "No id" })), None);
    }

    #[test]
    fn a_refused_setting_is_told_with_its_reason() {
        let devices = vec![device_named("/homekit/blinds", "Blinds"), device_named("/homekit/fan", "Ceiling Fan")];
        let refused = json!([
            { "path": "/homekit/blinds", "reason": "Blinds did not take its tilt: the device does not take that value" },
            { "path": "/homekit/fan", "reason": "not allowed for the one who activated the scene" }
        ]);
        let outcome = SceneOutcome {
            requested: 3,
            confirmed: 1,
            rejected: 2,
            refused_names: refused_with_reasons(&devices, &refused, &json!(["/homekit/blinds", "/homekit/fan"])),
            ..SceneOutcome::default()
        };
        assert_eq!(
            activated_line("Evening", 3, &outcome),
            "Activated Evening: 1 of 3 settings applied, 2 refused (Blinds did not take its tilt: the device does not take that value; Ceiling Fan: not allowed for the one who activated the scene)\n"
        );
        // An answer from an older hub, without reasons, still names the devices.
        assert_eq!(
            refused_with_reasons(&devices, &Value::Null, &json!(["/homekit/fan"])),
            vec!["Ceiling Fan".to_owned()]
        );
    }

    #[test]
    fn activating_a_scene_names_the_devices_that_did_not_go_through() {
        let outcome = SceneOutcome {
            requested: 4,
            confirmed: 1,
            rejected: 1,
            unresolved: 1,
            no_answer: 1,
            not_sent: 1,
            refused_names: vec!["Front door".to_owned()],
            no_answer_names: vec!["Porch light".to_owned()],
            not_sent_names: vec!["Hall lamp".to_owned()],
            gone_names: vec!["old-lamp".to_owned()],
            ..SceneOutcome::default()
        };
        assert_eq!(
            activated_line("Evening", 4, &outcome),
            "Activated Evening: 1 of 5 settings applied, 1 refused (Front door), 1 sent with no answer in time (Porch light), 1 not sent in time (Hall lamp), 1 for devices that are gone (old-lamp)\n"
        );
        let devices = vec![device_named("/home/porch", "Porch light")];
        assert_eq!(
            names_for_paths(&devices, &json!(["/home/porch", "/home/attic/old-lamp"])),
            vec!["Porch light".to_owned(), "old-lamp".to_owned()]
        );
    }

    #[test]
    fn a_scene_keeps_every_device_that_can_be_put_back_and_says_what_it_left_out() {
        let row = |path: &str, name: &str, emitted: &[&str], accepted: &[&str]| SceneRow {
            device: device_named(path, name),
            emitted: emitted.iter().map(|s| (*s).to_owned()).collect(),
            accepted: accepted.iter().map(|s| (*s).to_owned()).collect(),
        };
        let rows = vec![
            row("/helpers/guest", "Guest mode", &["helper.boolean@1", "switch@1", "name@1"], &["switch@1", "helper.boolean@1", "switch.toggle.request@1"]),
            row("/helpers/porch", "Porch light", &["helper.boolean@1", "switch@1"], &["switch@1", "helper.boolean@1"]),
            row("/helpers/volume", "Volume", &["helper.number@1", "name@1"], &["helper.number.request@1", "helper.number@1"]),
            row("/helpers/all", "All Switches", &["group.switch@1", "switch@1"], &["switch@1"]),
            row("/home/den/lamp", "Lamp", &["switch@1", "brightness@1"], &["switch@1", "brightness@1"]),
            row("/helpers/tea", "Tea timer", &["helper.timer@1", "timer.finished@1"], &["helper.timer.request@1"]),
            row("/helpers/meter", "Meter", &["utility.meter@1"], &["utility.meter.request@1"]),
            row("/home/hall/temp", "Hall", &["temperature@1"], &[]),
        ];
        let plan = scene_plan(&rows);
        assert_eq!(plan.kinds, ["switch@1", "brightness@1", "helper.number@1"]);
        assert_eq!(plan.keepable, ["/helpers/guest", "/helpers/porch", "/helpers/volume", "/helpers/all", "/home/den/lamp"]);
        assert_eq!(plan.left_out, [("Tea timer".to_owned(), LEFT_OUT_TIMER.to_owned())]);
        assert_eq!(plan.readings_only, 2);

        let many: Vec<SceneRow> = (0..12)
            .map(|i| row(&format!("/home/x/d{i}"), &format!("D{i}"), &[&format!("kind{i:02}@1")], &[&format!("kind{i:02}@1")]))
            .collect();
        let capped = scene_plan(&many);
        assert_eq!(capped.kinds.len(), MAX_SCENE_KINDS);
        assert_eq!(capped.left_out.len(), 12 - MAX_SCENE_KINDS);
        assert!(scene_plan(&[]).kinds.is_empty());

        // After the capture: what was kept, what the hub left out and what had no state yet.
        let capture = json!({
            "left_out": [{"path": "/helpers/all", "reason": "its devices are not all on or all off, so each of them is kept on its own instead"}],
            "not_allowed": 1
        });
        let kept = ["/helpers/guest", "/helpers/volume", "/home/den/lamp"];
        let devices: Vec<Device> = rows.iter().map(|r| r.device.clone()).collect();
        let lines = left_out_lines(&plan, &kept, &capture, &devices);
        assert_eq!(
            lines,
            [
                "Tea timer: a timer can't be put back where it was",
                "All Switches: its devices are not all on or all off, so each of them is kept on its own instead",
                "Porch light: it has not reported its state yet",
                "1 setting this access may not set",
                "2 devices that only report readings",
            ]
        );
    }

    #[test]
    fn a_new_scene_takes_the_first_free_number() {
        assert_eq!(free_scene_id(&[]), "scene-1");
        let scenes = vec![json!({"id": "scene-1", "name": "Evening"}), json!({"id": "scene-3"})];
        assert_eq!(free_scene_id(&scenes), "scene-2");
        assert_eq!(check_scene_name(&scenes, "evening", None).unwrap_err().code, "name_taken");
        assert!(check_scene_name(&scenes, "Evening", Some("scene-1")).is_ok());
        assert_eq!(check_scene_name(&scenes, "", None).unwrap_err().code, "empty_name");
        // Taken: the answer names the scene that has it, as it is shown, as rooms do.
        let taken = check_scene_name(&scenes, "evening", None).unwrap_err();
        assert_eq!(taken.message, "There is already a scene called Evening. Choose another name.");
        // One rule for every name a person gives: 40 characters, said the same way.
        let long = check_scene_name(&scenes, &"S".repeat(41), None).unwrap_err();
        assert_eq!(long.message, "Use a scene name of 40 characters or fewer.");
        assert!(check_scene_name(&scenes, &"S".repeat(40), None).is_ok());
    }

    #[test]
    fn routine_and_scene_titles_read_as_words() {
        assert_eq!(title_from_id("flow-garage-motion"), "Garage motion");
        assert_eq!(title_from_id("movie_night"), "Movie Night");
        assert_eq!(display_name(&json!({"id": "x", "name": " Good night "})), "Good night");
        assert_eq!(display_name(&json!({"id": "scene-wake-up"})), "Wake Up");
    }

    #[test]
    fn routines_are_found_by_name_with_or_without_the_apps_number() {
        let flows = vec![
            json!({"id": "flow-evening-lamp-1"}),
            json!({"id": "flow-porch-2"}),
            json!({"id": "flow-porch-3"}),
        ];
        assert_eq!(pick_named(&flows, "evening lamp", "routine").unwrap()["id"], "flow-evening-lamp-1");
        assert_eq!(pick_named(&flows, "Evening Lamp 1", "routine").unwrap()["id"], "flow-evening-lamp-1");
        assert_eq!(pick_named(&flows, "porch 3", "routine").unwrap()["id"], "flow-porch-3");
        let two = pick_named(&flows, "porch", "routine").unwrap_err();
        assert_eq!(two.exit, Exit::Usage);
        let none = pick_named(&flows, "garage", "routine").unwrap_err();
        assert_eq!(none.exit, Exit::NotFound);
    }

    #[test]
    fn a_scene_name_is_one_line_and_shown_as_stored() {
        let scenes = vec![json!({"id": "scene-1", "name": "Evening"})];
        for typed in ["STab\there", "SLine\nBreak"] {
            let refused = check_scene_name(&scenes, typed, None).expect_err("one line");
            assert!(refused.message.contains("without tabs or line breaks"), "{}", refused.message);
        }
        assert!(check_scene_name(&scenes, &"\u{1f525}".repeat(40), None).is_ok());
        assert!(check_scene_name(&scenes, "\u{200b}", None).is_err());
        assert_eq!(shown_exactly("STab\there"), "STab\\there");
        assert_eq!(shown_exactly("SLine\nBreak"), "SLine\\nBreak");
    }

    #[test]
    fn a_scene_or_routine_name_in_two_unicode_forms_or_without_accents() {
        let scenes = vec![json!({"id": "scene-1", "name": "Caf\u{e9}"}), json!({"id": "scene-2", "name": "Lamp"})];
        assert_eq!(pick_named(&scenes, "Cafe\u{301}", "scene").unwrap()["id"], "scene-1");
        assert_eq!(pick_named(&scenes, "cafe", "scene").unwrap()["id"], "scene-1");
        let both = vec![json!({"id": "scene-1", "name": "Caf\u{e9}"}), json!({"id": "scene-2", "name": "Caf\u{e8}"})];
        let asked = pick_named(&both, "Cafe", "scene").unwrap_err();
        assert_eq!(asked.exit, Exit::Usage);
        assert!(asked.message.contains("Caf\u{e9}") && asked.message.contains("Caf\u{e8}"), "{}", asked.message);
    }

    #[test]
    fn an_empty_name_finds_no_routine_or_scene() {
        // Even when the only routine or scene has no name, or a name made of separators.
        let only = vec![json!({"id": "", "name": ""})];
        let dashes = vec![json!({"id": "scene-1", "name": "--"})];
        for query in ["", "  ", "-", "\u{200b}"] {
            for items in [&only, &dashes] {
                let refused = pick_named(items, query, "routine").unwrap_err();
                assert_eq!(refused.exit, Exit::Usage, "{query:?}");
                assert_eq!(refused.code, "empty_name", "{query:?}");
            }
        }
    }

    #[test]
    fn conditions_read_as_a_few_plain_words() {
        let none: Vec<Device> = Vec::new();
        assert_eq!(condition_words(&json!({"kind": "sun", "daytime": false}), &none, TempUnit::default()), "it's dark");
        assert_eq!(condition_words(&json!({"kind": "sun", "daytime": true}), &none, TempUnit::default()), "it's daytime");
        let locked = json!({"kind": "state", "path": "/home/hall/front-door", "schema": "lock@1",
            "predicate": {"op": "field_equals", "pointer": "locked", "value": true}});
        assert_eq!(condition_words(&locked, &none, TempUnit::default()), "Front Door is locked");
        let warm = json!({"kind": "state", "path": "/home/hall/thermo", "schema": "temperature@1",
            "predicate": {"op": "greater_than", "pointer": "celsius", "threshold": 25.0}});
        assert_eq!(condition_words(&warm, &none, TempUnit::default()), "Thermo is above 77°F");
    }

    #[test]
    fn multi_trait_camera_with_lock_schema_uses_lock_safety_wording() {
        let doorbell: Device = serde_json::from_value(json!({
            "id": uuid::Uuid::now_v7(),
            "path": "/home/entry/doorbell",
            "name": "Front Doorbell",
            "own_name": "Front Doorbell",
            "room": "Entry",
            "integration": "demo",
            "kind": "camera",
            "available": true,
            "summary": "Locked",
            "state": {},
            "capabilities": [],
        }))
        .expect("a camera device");
        let plan = Planned {
            schema: "lock@1".to_owned(),
            payload: json!({ "locked": false }),
            doing: "Unlocking Front Doorbell".to_owned(),
            done: "Front Doorbell is unlocked".to_owned(),
            via: None,
        };
        let hub = Hub {
            client: WrathClient::new("http://127.0.0.1:1", None).expect("client"),
            conn: Connection {
                url: "http://127.0.0.1:1".to_owned(),
                token: None,
                source: None,
                problem: None,
                config_problem: None,
            },
            json: false,
            unit: TempUnit::default(),
        };
        let req = wrath_protocol::Event::request(
            wrath_protocol::ThingId::mint(),
            Path::new("/home/entry/doorbell").unwrap(),
            SchemaName::parse("lock@1").unwrap(),
            json!({ "locked": false }),
            1_000,
            PrincipalId::root(),
            wrath_protocol::Origin::Human,
        );

        for code in ["not_confirmed", "device_unreachable"] {
            let reply = RequestResponse {
                change: None,
                correlation_id: wrath_protocol::CorrelationId::mint(),
                outcome: wrath_protocol::Event::response_to(
                    &req,
                    SchemaName::parse("adapter.error@1").unwrap(),
                    json!({ "ok": false, "code": code }),
                    PrincipalId::root(),
                    wrath_protocol::Origin::Adapter,
                ),
            };
            let problem = outcome(&Sent { reply: Ok(reply), approval: None }, &hub, &doorbell, &plan)
                .expect_err("unconfirmed lock must fail");
            assert_eq!(problem.code, "not_confirmed", "{code}");
            assert_eq!(
                problem.message,
                "Front Doorbell may still be changing. Check it before trying again.",
                "{code}"
            );
            assert!(!problem.message.contains("nothing changed"), "{code}: {}", problem.message);
        }

        let correlation_id = req.correlation_id().unwrap_or_else(wrath_protocol::CorrelationId::mint);
        let timeout = RequestResponse {
            change: None,
            correlation_id,
            outcome: wrath_protocol::Event::derived_from(
                &req,
                req.thing_id,
                req.path.clone(),
                req.schema.clone(),
                json!({}),
                EventKind::Rejection { correlation_id, reason: RejectionReason::Timeout },
                PrincipalId::root(),
                wrath_protocol::Origin::Adapter,
            ),
        };
        let problem = outcome(&Sent { reply: Ok(timeout), approval: None }, &hub, &doorbell, &plan)
            .expect_err("timed out lock must fail");
        assert_eq!(problem.code, "not_confirmed");
        assert_eq!(
            problem.message,
            "Front Doorbell may still be changing. Check it before trying again."
        );
    }

    #[test]
    fn set_action_parses_color_hex_rgb_and_names() {
        let hex = set_action("color", "#FF6A00", "Office 1").expect("hex color");
        match hex {
            Action::SetColor { hue, saturation } => {
                assert!((hue - 24.94).abs() < 0.01, "hue={hue}");
                assert!((saturation - 1.0).abs() < 1e-6);
            }
            other => panic!("expected Action::SetColor, got {other:?}"),
        }

        let named = set_action("color", "orange", "Office 1").expect("named color");
        assert!(matches!(named, Action::SetColor { .. }));

        let rgb = set_action("colour", "rgb(255, 106, 0)", "Office 1").expect("rgb color");
        assert!(matches!(rgb, Action::SetColor { .. }));

        let bad = set_action("color", "not-a-color", "Office 1").unwrap_err();
        assert_eq!(bad.code, "bad_value");
        assert!(!bad.message.contains('\u{2014}'));
        assert!(!bad.message.contains('\u{00b7}'));
    }
}
