//! `totem matter`: commission, inspect, list, share and remove native Matter devices.
//!
//! `totem matter parse <code>` runs strictly offline using `totem-matter` and never prints
//! the raw setup passcode. The online commands (`add`, `list`, `share`, `remove`) talk to the
//! hub's owner-only `/matter/controller` request surface (`matter.commission@1`,
//! `matter.nodes@1`, `matter.open_window@1`, `matter.remove_node@1`).

use std::io::{BufRead, Write};
use std::net::SocketAddr;

use clap::{Args, Subcommand};
use serde_json::{json, Value};
use totem_client::ClientError;
use totem_matter::clusters::administrator_commissioning::CommissioningTimeout;
use totem_matter::ids::NodeId;
use totem_matter::onboarding::{CommissioningFlow, OnboardingPayload, RendezvousFlags};
use totem_protocol::{EventKind, Path, RejectionReason, SchemaName, SubmitRequestBody};

use crate::everyday::{json_out, print, Hub};
use crate::format::sanitize_terminal;
use crate::home::text;
use crate::problem::{Exit, Problem};

/// Default Matter controller management path on the hub.
const DEFAULT_CONTROLLER_PATH: &str = "/matter/controller";
/// Default Matter UDP port.
const DEFAULT_MATTER_PORT: u16 = 5540;
/// Default multi-admin commissioning window timeout in seconds.
const DEFAULT_WINDOW_TIMEOUT_SECS: u16 = 180;

const SCHEMA_COMMISSION: &str = "matter.commission@1";
const SCHEMA_NODES: &str = "matter.nodes@1";
const SCHEMA_OPEN_WINDOW: &str = "matter.open_window@1";
const SCHEMA_REMOVE_NODE: &str = "matter.remove_node@1";
const SCHEMA_ADAPTER_ERROR: &str = "adapter.error@1";

/// Arguments for `totem matter`.
#[derive(Debug, Args)]
pub struct MatterArgs {
    #[command(subcommand)]
    pub command: MatterCommand,
}

/// `totem matter` subcommands.
#[derive(Debug, Subcommand)]
pub enum MatterCommand {
    /// Inspect a Matter QR code (MT:...) or 11/21-digit manual pairing code offline
    Parse {
        /// The MT: QR code payload or 11/21-digit manual pairing code
        #[arg(value_name = "CODE")]
        code: String,
    },
    /// Commission a Matter device using its QR or manual pairing code (optional --name <NAME>)
    Add {
        /// The MT: QR code payload or 11/21-digit manual pairing code
        #[arg(value_name = "CODE")]
        code: String,

        /// Local IP (use fe80::1%4 for a scoped address). Omit to discover on the hub.
        #[arg(long, alias = "address", value_name = "IP")]
        host: Option<String>,

        /// The device's Matter UDP port (defaults to discovered port or 5540)
        #[arg(long, value_name = "PORT")]
        port: Option<u16>,

        /// Optional friendly name for the device
        #[arg(long, value_name = "NAME", hide = true)]
        name: Option<String>,
    },
    /// List commissioned Matter devices and their connection state
    List,
    /// Inspect one commissioned Matter node, its endpoints and its fabrics
    Inspect {
        /// The Matter node id shown by `totem matter list`
        #[arg(value_name = "NODE")]
        node_id: u64,
    },
    /// Open a timed commissioning window to share a device with Apple Home or Google Home
    Share {
        /// The Matter node id shown by `totem matter list`
        #[arg(value_name = "NODE")]
        node_id: u64,

        /// How many seconds the commissioning window stays open (180 to 900)
        #[arg(long, value_name = "SECONDS", default_value_t = DEFAULT_WINDOW_TIMEOUT_SECS)]
        timeout_secs: u16,
    },
    /// Remove this hub from a Matter device and forget it
    Remove {
        /// The Matter node id shown by `totem matter list`
        #[arg(value_name = "NODE")]
        node_id: u64,

        /// Remove it without asking to confirm first
        #[arg(long, short = 'y')]
        yes: bool,
    },
}

type Done = Result<(), Problem>;

/// Runs `totem matter parse <code>` completely offline without touching the hub.
pub fn parse_code<W: Write>(code: &str, json_mode: bool, out: &mut W) -> Done {
    let payload = parse_onboarding_code(code)?;
    match payload {
        OnboardingPayload::Qr(qr) => {
            let flow_id = match qr.commissioning_flow {
                CommissioningFlow::Standard => "standard",
                CommissioningFlow::UserIntent => "user_intent",
                CommissioningFlow::Custom => "custom",
            };
            let flow_label = match qr.commissioning_flow {
                CommissioningFlow::Standard => "Standard",
                CommissioningFlow::UserIntent => "User intent",
                CommissioningFlow::Custom => "Custom",
            };
            let (flag_ids, flag_labels) = rendezvous_descriptions(qr.rendezvous);
            if json_mode {
                return json_out(
                    out,
                    &json!({
                        "ok": true,
                        "format": "qr",
                        "discriminator": qr.discriminator.get(),
                        "short_discriminator": qr.discriminator.short().get(),
                        "vendor_id": qr.vendor_id.get(),
                        "product_id": qr.product_id.get(),
                        "commissioning_flow": flow_id,
                        "rendezvous": flag_ids,
                        "rendezvous_bits": qr.rendezvous.bits(),
                        "extensions_count": qr.extensions.len(),
                    }),
                );
            }
            let rendezvous_text = if flag_labels.is_empty() {
                "None".to_string()
            } else {
                flag_labels.join(", ")
            };
            let mut body = String::new();
            body.push_str("Format               QR code\n");
            body.push_str(&format!(
                "Discriminator        {} (short: {})\n",
                qr.discriminator.get(),
                qr.discriminator.short().get()
            ));
            body.push_str(&format!(
                "Vendor ID            0x{:04X} ({})\n",
                qr.vendor_id.get(),
                qr.vendor_id.get()
            ));
            body.push_str(&format!(
                "Product ID           0x{:04X} ({})\n",
                qr.product_id.get(),
                qr.product_id.get()
            ));
            body.push_str(&format!("Commissioning flow   {flow_label}\n"));
            body.push_str(&format!("Rendezvous           {rendezvous_text}\n"));
            if !qr.extensions.is_empty() {
                body.push_str(&format!("Extensions           {}\n", qr.extensions.len()));
            }
            print(out, &body)
        }
        OnboardingPayload::Manual(manual) => {
            let digits_len = if manual.vendor_product.is_some() {
                21
            } else {
                11
            };
            if json_mode {
                let mut doc = serde_json::Map::new();
                doc.insert("ok".into(), Value::Bool(true));
                doc.insert("format".into(), Value::String("manual".into()));
                doc.insert("digits_length".into(), Value::from(digits_len));
                doc.insert(
                    "short_discriminator".into(),
                    Value::from(manual.discriminator.get()),
                );
                if let Some((vendor, product)) = manual.vendor_product {
                    doc.insert("vendor_id".into(), Value::from(vendor.get()));
                    doc.insert("product_id".into(), Value::from(product.get()));
                }
                return json_out(out, &Value::Object(doc));
            }
            let mut body = String::new();
            body.push_str(&format!(
                "Format               Manual pairing code ({digits_len} digits)\n"
            ));
            body.push_str(&format!(
                "Short discriminator  {}\n",
                manual.discriminator.get()
            ));
            if let Some((vendor, product)) = manual.vendor_product {
                body.push_str(&format!(
                    "Vendor ID            0x{:04X} ({})\n",
                    vendor.get(),
                    vendor.get()
                ));
                body.push_str(&format!(
                    "Product ID           0x{:04X} ({})\n",
                    product.get(),
                    product.get()
                ));
            }
            print(out, &body)
        }
    }
}

/// Runs online `totem matter` commands against the hub.
pub async fn run<R: BufRead, W: Write, E: Write>(
    hub: &Hub,
    command: &MatterCommand,
    input: &mut R,
    interactive: bool,
    out: &mut W,
    err: &mut E,
) -> Done {
    match command {
        MatterCommand::Parse { code } => parse_code(code, hub.json, out),
        MatterCommand::Add {
            code,
            host,
            port,
            name,
        } => add_node(hub, code, host.as_deref(), *port, name.as_deref(), out).await,
        MatterCommand::List => list_nodes(hub, out).await,
        MatterCommand::Inspect { node_id } => inspect_node(hub, *node_id, out).await,
        MatterCommand::Share {
            node_id,
            timeout_secs,
        } => share_node(hub, *node_id, *timeout_secs, out).await,
        MatterCommand::Remove { node_id, yes } => {
            remove_node(hub, *node_id, *yes, input, interactive, out, err).await
        }
    }
}

async fn add_node<W: Write>(
    hub: &Hub,
    code: &str,
    host: Option<&str>,
    port: Option<u16>,
    name: Option<&str>,
    out: &mut W,
) -> Done {
    // Parse and validate pairing code, optional name, and address locally before sending.
    parse_onboarding_code(code)?;
    if port == Some(0) {
        return Err(Problem::usage(
            "invalid_port",
            "Port must be between 1 and 65535.",
        ));
    }
    let clean_name = name.map(validate_device_name).transpose()?;
    let target = host.map(|raw| parse_host_and_port(raw, port)).transpose()?;
    let mut req = json!({ "code": code.trim() });
    if let Some(addr) = target {
        req["host"] = match addr {
            SocketAddr::V6(v6) if v6.scope_id() != 0 => json!(format!("{}%{}", v6.ip(), v6.scope_id())),
            _ => json!(addr.ip()),
        };
    }
    if let Some(port) = target.map(|addr| addr.port()).or(port) {
        req["port"] = json!(port);
    }
    if let Some(label) = &clean_name {
        req["name"] = json!(label);
    }
    // Allow a four-second browse and at most eight 30-second attempts on the hub.
    let deadline = if target.is_some() { 45_000 } else { 250_000 };
    let reply = send_matter_request(hub, SCHEMA_COMMISSION, req, deadline).await?;

    if hub.json {
        return json_out(out, &with_ok_true(reply));
    }

    let node_id = reply.get("node_id").and_then(Value::as_u64).unwrap_or(0);
    let address = reply
        .get("address")
        .and_then(Value::as_str)
        .map(sanitize_terminal)
        .unwrap_or_else(|| target.map_or_else(|| "the discovered address".into(), |a| a.to_string()));
    let vendor_id = reply
        .get("vendor_id")
        .and_then(Value::as_u64)
        .unwrap_or(0);
    let product_id = reply
        .get("product_id")
        .and_then(Value::as_u64)
        .unwrap_or(0);
    let label = reply
        .get("label")
        .and_then(Value::as_str)
        .map(sanitize_terminal)
        .or_else(|| clean_name.as_deref().map(sanitize_terminal));

    let mut body = format!("Added Matter node {node_id} at {address}.\n");
    if let Some(label) = label {
        body.push_str(&format!("Name        {label}\n"));
    }
    if vendor_id != 0 || product_id != 0 {
        body.push_str(&format!(
            "Vendor ID   0x{vendor_id:04X} ({vendor_id})\nProduct ID  0x{product_id:04X} ({product_id})\n"
        ));
    }
    print(out, &body)
}

async fn list_nodes<W: Write>(hub: &Hub, out: &mut W) -> Done {
    let reply = send_matter_request(hub, SCHEMA_NODES, json!({}), 15_000).await?;

    if hub.json {
        return json_out(out, &with_ok_true(reply));
    }

    let nodes = reply
        .get("nodes")
        .and_then(Value::as_array)
        .cloned()
        .unwrap_or_default();

    if nodes.is_empty() {
        return print(out, "No Matter devices are commissioned yet.\n");
    }

    let mut rows: Vec<[String; 6]> = Vec::with_capacity(nodes.len() + 1);
    rows.push([
        "Node".to_string(),
        "Product".to_string(),
        "Vendor".to_string(),
        "Address".to_string(),
        "Endpoints".to_string(),
        "State".to_string(),
    ]);

    for node in &nodes {
        let node_id = node
            .get("node_id")
            .and_then(Value::as_u64)
            .map(|id| id.to_string())
            .unwrap_or_else(|| "?".to_string());
        let product = node
            .get("label")
            .and_then(Value::as_str)
            .or_else(|| node.get("product_name").and_then(Value::as_str))
            .map(sanitize_terminal)
            .unwrap_or_else(|| {
                let pid = node.get("product_id").and_then(Value::as_u64).unwrap_or(0);
                format!("0x{pid:04X}")
            });
        let vendor = node
            .get("vendor_name")
            .and_then(Value::as_str)
            .map(sanitize_terminal)
            .unwrap_or_else(|| {
                let vid = node.get("vendor_id").and_then(Value::as_u64).unwrap_or(0);
                format!("0x{vid:04X}")
            });
        let address = node
            .get("address")
            .and_then(Value::as_str)
            .map(sanitize_terminal)
            .unwrap_or_else(|| "-".to_string());
        let ep_count = node
            .get("endpoints")
            .and_then(Value::as_array)
            .map_or(0, Vec::len);
        let reachable = node
            .get("reachable")
            .and_then(Value::as_bool)
            .unwrap_or(false);
        let subscribed = node
            .get("subscribed")
            .and_then(Value::as_bool)
            .unwrap_or(false);
        let state = match (reachable, subscribed) {
            (true, true) => "Online (subscribed)",
            (true, false) => "Online",
            (false, _) => "Offline",
        };
        rows.push([
            node_id,
            product,
            vendor,
            address,
            ep_count.to_string(),
            state.to_string(),
        ]);
    }

    let mut widths = [0usize; 6];
    for row in &rows {
        for (i, cell) in row.iter().enumerate() {
            widths[i] = widths[i].max(cell.len());
        }
    }

    let mut text_out = String::new();
    for row in &rows {
        text_out.push_str(&format!(
            "{:<w0$}  {:<w1$}  {:<w2$}  {:<w3$}  {:<w4$}  {}\n",
            row[0],
            row[1],
            row[2],
            row[3],
            row[4],
            row[5],
            w0 = widths[0],
            w1 = widths[1],
            w2 = widths[2],
            w3 = widths[3],
            w4 = widths[4],
        ));
    }
    print(out, &text_out)
}

async fn inspect_node<W: Write>(hub: &Hub, node_id: u64, out: &mut W) -> Done {
    validate_node_id(node_id)?;
    let reply = send_matter_request(hub, SCHEMA_NODES, json!({}), 15_000).await?;
    let nodes = reply
        .get("nodes")
        .and_then(Value::as_array)
        .cloned()
        .unwrap_or_default();
    let Some(node) = nodes
        .into_iter()
        .find(|n| n.get("node_id").and_then(Value::as_u64) == Some(node_id))
    else {
        return Err(Problem::not_found(
            "unknown_matter_node",
            format!(
                "No commissioned Matter node has id {node_id}. Run `totem matter list` to see commissioned devices."
            ),
        ));
    };

    if hub.json {
        return json_out(out, &with_ok_true(node));
    }

    print(out, &format_node_inspect(&node))
}

/// Formats one commissioned Matter node summary from `matter.nodes@1` for `totem matter inspect`.
pub fn format_node_inspect(node: &Value) -> String {
    let node_id = node
        .get("node_id")
        .and_then(Value::as_u64)
        .map(|id| id.to_string())
        .unwrap_or_else(|| "?".to_string());
    let label = node
        .get("label")
        .and_then(Value::as_str)
        .map(sanitize_terminal)
        .filter(|s| !s.is_empty());
    let product_id = node.get("product_id").and_then(Value::as_u64).unwrap_or(0);
    let product_name = node
        .get("product_name")
        .and_then(Value::as_str)
        .map(sanitize_terminal)
        .filter(|s| !s.is_empty());
    let vendor_id = node.get("vendor_id").and_then(Value::as_u64).unwrap_or(0);
    let vendor_name = node
        .get("vendor_name")
        .and_then(Value::as_str)
        .map(sanitize_terminal)
        .filter(|s| !s.is_empty());
    let address = node
        .get("address")
        .and_then(Value::as_str)
        .map(sanitize_terminal)
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| "-".to_string());
    let reachable = node
        .get("reachable")
        .and_then(Value::as_bool)
        .unwrap_or(false);
    let subscribed = node
        .get("subscribed")
        .and_then(Value::as_bool)
        .unwrap_or(false);
    let state = match (reachable, subscribed) {
        (true, true) => "Online (subscribed)",
        (true, false) => "Online",
        (false, _) => "Offline",
    };

    let product_line = match product_name {
        Some(name) if product_id != 0 => format!("{name} (0x{product_id:04X})"),
        Some(name) => name,
        None => format!("0x{product_id:04X}"),
    };
    let vendor_line = match vendor_name {
        Some(name) if vendor_id != 0 => format!("{name} (0x{vendor_id:04X})"),
        Some(name) => name,
        None => format!("0x{vendor_id:04X}"),
    };

    let mut body = String::new();
    body.push_str(&format!("Node        {node_id}\n"));
    if let Some(label) = label {
        body.push_str(&format!("Name        {label}\n"));
    }
    body.push_str(&format!("Product     {product_line}\n"));
    body.push_str(&format!("Vendor      {vendor_line}\n"));
    body.push_str(&format!("Address     {address}\n"));
    body.push_str(&format!("State       {state}\n"));

    let endpoints = node
        .get("endpoints")
        .and_then(Value::as_array)
        .map(Vec::as_slice)
        .unwrap_or(&[]);
    body.push_str(&format!("\nEndpoints ({}):\n", endpoints.len()));
    if endpoints.is_empty() {
        body.push_str("  None\n");
    } else {
        for ep in endpoints {
            let ep_id = ep
                .get("endpoint_id")
                .and_then(Value::as_u64)
                .map(|id| id.to_string())
                .unwrap_or_else(|| "?".to_string());
            let ep_path = ep
                .get("path")
                .and_then(Value::as_str)
                .map(sanitize_terminal)
                .unwrap_or_else(|| "-".to_string());
            let ep_name = ep
                .get("name")
                .and_then(Value::as_str)
                .map(sanitize_terminal)
                .filter(|s| !s.is_empty());
            let avail = ep
                .get("available")
                .and_then(Value::as_bool)
                .unwrap_or(false);
            let bridged = ep.get("bridged").and_then(Value::as_bool).unwrap_or(false);
            let schemas: Vec<String> = ep
                .get("schemas")
                .and_then(Value::as_array)
                .map(|arr| {
                    arr.iter()
                        .filter_map(Value::as_str)
                        .map(sanitize_terminal)
                        .collect()
                })
                .unwrap_or_default();

            let mut status_parts = vec![if avail { "available" } else { "unavailable" }];
            if bridged {
                status_parts.push("bridged");
            }
            let status_text = status_parts.join(", ");
            match ep_name {
                Some(name) => {
                    body.push_str(&format!("  Endpoint {ep_id} ({name}) - {ep_path} [{status_text}]\n"));
                }
                None => {
                    body.push_str(&format!("  Endpoint {ep_id} - {ep_path} [{status_text}]\n"));
                }
            }
            if !schemas.is_empty() {
                body.push_str(&format!("    Schemas: {}\n", schemas.join(", ")));
            }
        }
    }

    let fabrics = node
        .get("fabrics")
        .and_then(Value::as_array)
        .map(Vec::as_slice)
        .unwrap_or(&[]);
    let commissioned = node
        .get("commissioned_fabrics")
        .and_then(Value::as_u64)
        .or_else(|| (!fabrics.is_empty()).then_some(fabrics.len() as u64));
    let supported = node.get("supported_fabrics").and_then(Value::as_u64);
    let fabric_header = match (commissioned, supported) {
        (Some(c), Some(s)) => format!("Fabrics ({c}/{s}):"),
        (Some(c), None) => format!("Fabrics ({c}):"),
        (None, Some(s)) => format!("Fabrics (0/{s}):"),
        (None, None) => "Fabrics:".to_string(),
    };
    body.push_str(&format!("\n{fabric_header}\n"));
    if fabrics.is_empty() {
        body.push_str("  None reported\n");
    } else {
        for fabric in fabrics {
            let idx = fabric
                .get("fabric_index")
                .and_then(Value::as_u64)
                .map(|i| i.to_string())
                .unwrap_or_else(|| "?".to_string());
            let flabel = fabric
                .get("label")
                .and_then(Value::as_str)
                .map(sanitize_terminal)
                .filter(|s| !s.is_empty())
                .unwrap_or_else(|| "(unlabeled)".to_string());
            let fvid = fabric.get("vendor_id").and_then(Value::as_u64).unwrap_or(0);
            let fid = fabric.get("fabric_id").and_then(Value::as_u64).unwrap_or(0);
            let fnid = fabric.get("node_id").and_then(Value::as_u64).unwrap_or(0);
            body.push_str(&format!(
                "  #{idx} {flabel} (vendor 0x{fvid:04X}, fabric 0x{fid:016X}, node {fnid})\n"
            ));
        }
    }

    body
}

async fn share_node<W: Write>(
    hub: &Hub,
    node_id: u64,
    timeout_secs: u16,
    out: &mut W,
) -> Done {
    validate_node_id(node_id)?;
    if CommissioningTimeout::new(timeout_secs).is_none() {
        return Err(Problem::usage(
            "invalid_timeout",
            "Commissioning window timeout must be between 180 and 900 seconds.",
        ));
    }

    let payload = json!({
        "node_id": node_id,
        "timeout_secs": timeout_secs,
    });
    let reply = send_matter_request(hub, SCHEMA_OPEN_WINDOW, payload, 20_000).await?;

    if hub.json {
        return json_out(out, &with_ok_true(reply));
    }

    let manual_code = reply
        .get("manual_code")
        .and_then(Value::as_str)
        .map(sanitize_terminal)
        .unwrap_or_default();
    let qr_payload = reply
        .get("qr_payload")
        .and_then(Value::as_str)
        .map(sanitize_terminal)
        .unwrap_or_default();
    let discriminator = reply
        .get("discriminator")
        .and_then(Value::as_u64)
        .unwrap_or(0);
    let secs = reply
        .get("timeout_secs")
        .and_then(Value::as_u64)
        .unwrap_or(u64::from(timeout_secs));

    let mut body = format!("Matter node {node_id} is ready to share for {secs} seconds.\n\n");
    body.push_str(&format!("Pairing code   {manual_code}\n"));
    if !qr_payload.is_empty() {
        body.push_str(&format!("QR payload     {qr_payload}\n"));
    }
    body.push_str(&format!("Discriminator  {discriminator}\n"));
    if !qr_payload.is_empty() {
        if let Some(qr) = crate::setup::qr_text(&qr_payload) {
            body.push('\n');
            body.push_str(&qr);
        }
    }
    body.push_str(
        "\nPaste the pairing code into Apple Home, Google Home or another Matter app before the window closes.\n",
    );
    print(out, &body)
}

async fn remove_node<R: BufRead, W: Write, E: Write>(
    hub: &Hub,
    node_id: u64,
    yes: bool,
    input: &mut R,
    interactive: bool,
    out: &mut W,
    err: &mut E,
) -> Done {
    validate_node_id(node_id)?;

    if !yes {
        if !interactive {
            return Err(Problem::usage(
                "confirm_remove",
                format!(
                    "Removing Matter node {node_id} takes this hub off the device. To remove it, run: totem matter remove {node_id} --yes"
                ),
            ));
        }
        let _ = write!(
            err,
            "Remove Matter node {node_id} from this hub? Type yes to remove it: "
        );
        let _ = err.flush();
        let mut line = String::new();
        input.read_line(&mut line).map_err(|e| {
            Problem::failed(
                "input_failed",
                format!("Couldn't read standard input: {e}."),
            )
        })?;
        if !line.trim().eq_ignore_ascii_case("yes") {
            return Err(Problem::failed("cancelled", "Nothing was removed."));
        }
    }

    let reply =
        send_matter_request(hub, SCHEMA_REMOVE_NODE, json!({ "node_id": node_id }), 20_000).await?;

    if hub.json {
        return json_out(out, &with_ok_true(reply));
    }
    print(out, &format!("Removed Matter node {node_id}.\n"))
}

fn parse_onboarding_code(code: &str) -> Result<OnboardingPayload, Problem> {
    OnboardingPayload::parse(code).map_err(|err| {
        Problem::usage(
            "invalid_matter_code",
            format!("Invalid Matter pairing code: {err}."),
        )
    })
}

const MAX_DEVICE_NAME_BYTES: usize = 128;

fn validate_device_name(raw: &str) -> Result<String, Problem> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.len() > MAX_DEVICE_NAME_BYTES {
        return Err(Problem::usage(
            "invalid_name",
            format!("Device name must be between 1 and {MAX_DEVICE_NAME_BYTES} bytes."),
        ));
    }
    Ok(trimmed.to_string())
}

fn parse_host_and_port(raw: &str, port_override: Option<u16>) -> Result<SocketAddr, Problem> {
    let raw = raw.trim();
    let host = raw.strip_prefix('[').and_then(|s| s.strip_suffix(']')).unwrap_or(raw);
    let mut addr = raw.parse::<SocketAddr>()
        .or_else(|_| host.parse().map(|ip| SocketAddr::new(ip, DEFAULT_MATTER_PORT)))
        .or_else(|_| format!("[{host}]:{DEFAULT_MATTER_PORT}").parse())
        .map_err(|_| Problem::usage("invalid_host", "Give a local IPv4 or IPv6 address."))?;
    if let Some(port) = port_override {
        addr.set_port(port);
    }
    if addr.port() == 0 {
        return Err(Problem::usage("invalid_port", "Port must be between 1 and 65535."));
    }
    Ok(addr)
}

fn validate_node_id(node_id: u64) -> Result<NodeId, Problem> {
    NodeId::new(node_id).map_err(|_| {
        Problem::usage(
            "invalid_node_id",
            format!("Invalid Matter node id {node_id}. Give an operational node id from `totem matter list`."),
        )
    })
}

fn rendezvous_descriptions(flags: RendezvousFlags) -> (Vec<&'static str>, Vec<&'static str>) {
    let mut ids = Vec::new();
    let mut labels = Vec::new();
    if flags.contains(RendezvousFlags::SOFT_AP) {
        ids.push("soft_ap");
        labels.push("Soft-AP");
    }
    if flags.contains(RendezvousFlags::BLE) {
        ids.push("ble");
        labels.push("BLE");
    }
    if flags.contains(RendezvousFlags::ON_NETWORK) {
        ids.push("on_network");
        labels.push("On-network");
    }
    if flags.contains(RendezvousFlags::WIFI_PAF) {
        ids.push("wifi_paf");
        labels.push("Wi-Fi PAF");
    }
    (ids, labels)
}

fn with_ok_true(value: Value) -> Value {
    match value {
        Value::Object(mut map) => {
            map.insert("ok".to_string(), Value::Bool(true));
            Value::Object(map)
        }
        other => json!({ "ok": true, "result": other }),
    }
}

fn sentence(message: &str) -> String {
    let clean = sanitize_terminal(message);
    let trimmed = clean.trim();
    if trimmed.is_empty() {
        return "The Matter controller refused the request.".to_string();
    }
    let mut out = text::capitalize(trimmed);
    if !out.ends_with(['.', '?', '!']) {
        out.push('.');
    }
    out
}

async fn discover_controller_path(hub: &Hub) -> Option<Path> {
    let paths = hub.client.list_paths().await.ok()?;
    let target = SchemaName::parse(SCHEMA_NODES).ok()?;
    paths
        .paths
        .into_iter()
        .find(|rec| rec.schemas_accepted.contains(&target))
        .map(|rec| rec.primary_path)
}

async fn send_matter_request(
    hub: &Hub,
    schema_name: &str,
    payload: Value,
    deadline_ms: u64,
) -> Result<Value, Problem> {
    let default_path = Path::new(DEFAULT_CONTROLLER_PATH).expect("static path valid");
    match send_to_path(hub, default_path.clone(), schema_name, payload.clone(), deadline_ms).await {
        Err(ControllerCall::Unavailable) => {
            if let Some(found) = discover_controller_path(hub).await {
                if found != default_path {
                    return send_to_path(hub, found, schema_name, payload, deadline_ms)
                        .await
                        .map_err(ControllerCall::into_problem);
                }
            }
            Err(ControllerCall::Unavailable.into_problem())
        }
        other => other.map_err(ControllerCall::into_problem),
    }
}

enum ControllerCall {
    Unavailable,
    Problem(Problem),
}

impl ControllerCall {
    fn into_problem(self) -> Problem {
        match self {
            Self::Unavailable => Problem::failed(
                "matter_unavailable",
                "Native Matter is not running on this hub. Enable [matter] with mode = \"native\" in totem.toml.",
            ),
            Self::Problem(p) => p,
        }
    }
}

async fn send_to_path(
    hub: &Hub,
    path: Path,
    schema_name: &str,
    payload: Value,
    deadline_ms: u64,
) -> Result<Value, ControllerCall> {
    let body = SubmitRequestBody {
        path,
        schema: SchemaName::parse(schema_name).expect("static schema valid"),
        payload,
        deadline_ms,
        caused_by: None,
    };
    let not_allowed = || {
        Problem::new(
            Exit::NotAllowed,
            "not_allowed",
            "Only the hub's owner can manage Matter devices. Ask the hub's owner for access.",
        )
    };
    let reply = match hub.client.send_request(&body).await {
        Ok(reply) => reply,
        Err(ClientError::Api { status: 403, .. }) => {
            return Err(ControllerCall::Problem(not_allowed()));
        }
        Err(ClientError::Api {
            status: 400 | 404,
            code,
            ..
        }) if code == "unknown_path" || code == "unknown_device" => {
            return Err(ControllerCall::Unavailable);
        }
        Err(err) => return Err(ControllerCall::Problem(hub.problem(&err))),
    };

    match &reply.outcome.kind {
        EventKind::Rejection {
            reason: RejectionReason::NoRoute,
            ..
        } => Err(ControllerCall::Unavailable),
        EventKind::Rejection {
            reason: RejectionReason::Denied { .. },
            ..
        } => Err(ControllerCall::Problem(not_allowed())),
        EventKind::Rejection { .. } => Err(ControllerCall::Problem(Problem::failed(
            "matter_busy",
            "The Matter controller did not answer in time. Try again.",
        ))),
        _ => {
            if reply.outcome.schema.as_str() == SCHEMA_ADAPTER_ERROR {
                let code = reply
                    .outcome
                    .payload
                    .get("code")
                    .and_then(Value::as_str)
                    .unwrap_or("matter_failed");
                let raw_msg = reply
                    .outcome
                    .payload
                    .get("message")
                    .and_then(Value::as_str)
                    .unwrap_or("The Matter controller refused the request.");
                let problem = match code {
                    "denied" => Problem::new(
                        Exit::NotAllowed,
                        "not_allowed",
                        format!("{} Ask the hub's owner for access.", sentence(raw_msg)),
                    ),
                    "unknown_node" => Problem::not_found("unknown_node", sentence(raw_msg)),
                    "invalid_code"
                    | "ambiguous_matter_device"
                    | "invalid_port"
                    | "invalid_address"
                    | "non_local_address"
                    | "invalid_name"
                    | "invalid_timeout"
                    | "invalid_node_id" => Problem::usage(code, sentence(raw_msg)),
                    _ => Problem::failed(code, sentence(raw_msg)),
                };
                return Err(ControllerCall::Problem(problem));
            }
            Ok(reply.outcome.payload)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use totem_matter::ids::{ProductId, VendorId};
    use totem_matter::onboarding::{Discriminator, ManualPairingCode, Passcode, QrPayload};

    #[test]
    fn parse_code_qr_and_manual_never_print_raw_passcode() {
        let passcode = Passcode::new(2020_2021).unwrap();
        let disc = Discriminator::new(3840).unwrap();
        let qr = QrPayload {
            vendor_id: VendorId::new(0xFFF1),
            product_id: ProductId::new(0x8000),
            commissioning_flow: CommissioningFlow::Standard,
            rendezvous: RendezvousFlags::BLE.union(RendezvousFlags::ON_NETWORK),
            discriminator: disc,
            passcode,
            extensions: Vec::new(),
        };
        let qr_str = qr.to_string();

        let mut human = Vec::new();
        parse_code(&qr_str, false, &mut human).unwrap();
        let human_str = String::from_utf8(human).unwrap();
        assert!(human_str.contains("3840"));
        assert!(human_str.contains("0xFFF1"));
        assert!(human_str.contains("0x8000"));
        assert!(human_str.contains("BLE"));
        assert!(human_str.contains("On-network"));
        assert!(!human_str.contains("20202021"), "must never print raw passcode");

        let mut json_buf = Vec::new();
        parse_code(&qr_str, true, &mut json_buf).unwrap();
        let json_str = String::from_utf8(json_buf).unwrap();
        assert!(!json_str.contains("20202021"), "JSON must never contain raw passcode");
        let parsed: Value = serde_json::from_str(&json_str).unwrap();
        assert_eq!(parsed["ok"], json!(true));
        assert_eq!(parsed["format"], json!("qr"));
        assert_eq!(parsed["discriminator"], json!(3840));
        assert_eq!(parsed["vendor_id"], json!(0xFFF1));
        assert_eq!(parsed["product_id"], json!(0x8000));

        let manual = ManualPairingCode {
            discriminator: disc.short(),
            passcode,
            vendor_product: None,
        }
        .digits();
        let mut manual_out = Vec::new();
        parse_code(&manual, false, &mut manual_out).unwrap();
        let manual_str = String::from_utf8(manual_out).unwrap();
        assert!(manual_str.contains("11 digits"));
        assert!(manual_str.contains("15"));
        assert!(!manual_str.contains("20202021"), "must never print raw passcode");
    }

    #[test]
    fn cli_parses_matter_add_without_address_and_with_optional_name() {
        use clap::Parser;
        use crate::cli::{Cli, Command};

        // Omitting --host / --address must succeed and parse optional --name.
        let cli = Cli::try_parse_from([
            "totem",
            "matter",
            "add",
            "3497-011-2332",
            "--name",
            "Wohnzimmer Heizkörper",
        ])
        .expect("matter add without --address must parse");
        match cli.command {
            Command::Matter(MatterArgs {
                command: MatterCommand::Add { code, .. },
            }) => {
                assert_eq!(code, "3497-011-2332");
            }
            other => panic!("unexpected command: {other:?}"),
        }

        // --address alias must also parse and extract fields cleanly.
        let cli_addr = Cli::try_parse_from([
            "totem",
            "matter",
            "add",
            "3497-011-2332",
            "--address",
            "[fd00::1]:5541",
            "--name",
            "Thermostat",
        ])
        .expect("matter add with --address must parse");
        match cli_addr.command {
            Command::Matter(MatterArgs {
                command:
                    MatterCommand::Add {
                        code,
                        host,
                        port,
                        name,
                    },
            }) => {
                assert_eq!(code, "3497-011-2332");
                assert_eq!(host.as_deref(), Some("[fd00::1]:5541"));
                assert_eq!(port, None);
                assert_eq!(name.as_deref(), Some("Thermostat"));
            }
            other => panic!("unexpected command: {other:?}"),
        }

        // `totem matter --help` advertises `add` (with optional --name) and `inspect`.
        use clap::CommandFactory;
        let mut root_cmd = Cli::command();
        let matter_cmd = root_cmd.find_subcommand_mut("matter").unwrap();
        let help = matter_cmd.render_help().to_string();
        assert!(help.contains("--name"), "help did not mention --name:\n{help}");
        assert!(help.contains("inspect"), "help did not mention inspect:\n{help}");
        assert!(!help.contains('\u{2014}'));
        assert!(!help.contains('\u{00b7}'));
    }

    #[test]
    fn cli_parses_matter_inspect_and_formats_node_endpoints_and_fabrics() {
        use clap::Parser;
        use crate::cli::{Cli, Command};

        let cli = Cli::try_parse_from(["totem", "matter", "inspect", "42"])
            .expect("matter inspect must parse");
        match cli.command {
            Command::Matter(MatterArgs {
                command: MatterCommand::Inspect { node_id },
            }) => assert_eq!(node_id, 42),
            other => panic!("unexpected command: {other:?}"),
        }

        let sample = json!({
            "node_id": 42,
            "address": "192.168.1.40:5540",
            "vendor_id": 0xFFF1,
            "product_id": 0x8000,
            "vendor_name": "Acme Matter",
            "product_name": "Desk Lamp",
            "label": "Office Lamp",
            "reachable": true,
            "subscribed": true,
            "supported_fabrics": 5,
            "commissioned_fabrics": 2,
            "endpoints": [
                {
                    "endpoint_id": 1,
                    "path": "/matter/node-42/ep-1",
                    "name": "Office Lamp",
                    "available": true,
                    "bridged": false,
                    "schemas": ["brightness@1", "color@1", "switch@1"]
                }
            ],
            "fabrics": [
                {
                    "fabric_index": 1,
                    "fabric_id": 1,
                    "node_id": 42,
                    "vendor_id": 0xFFF1,
                    "label": "Totem"
                },
                {
                    "fabric_index": 2,
                    "fabric_id": 2,
                    "node_id": 99,
                    "vendor_id": 0x1349,
                    "label": "Apple Home"
                }
            ]
        });

        let rendered = format_node_inspect(&sample);
        assert!(rendered.contains("42"), "{rendered}");
        assert!(rendered.contains("Office Lamp"), "{rendered}");
        assert!(rendered.contains("Acme Matter"), "{rendered}");
        assert!(rendered.contains("Desk Lamp"), "{rendered}");
        assert!(rendered.contains("192.168.1.40:5540"), "{rendered}");
        assert!(rendered.contains("Online (subscribed)"), "{rendered}");
        assert!(rendered.contains("/matter/node-42/ep-1"), "{rendered}");
        assert!(rendered.contains("color@1"), "{rendered}");
        assert!(rendered.contains("Totem"), "{rendered}");
        assert!(rendered.contains("Apple Home"), "{rendered}");
        assert!(rendered.contains("2/5"), "{rendered}");
        assert!(!rendered.contains('\u{2014}'), "no em dash: {rendered}");
        assert!(!rendered.contains('\u{00b7}'), "no middle dot: {rendered}");
    }

    #[test]
    fn parse_host_and_port_handles_ipv4_ipv6_brackets_and_overrides() {
        assert_eq!(
            parse_host_and_port("192.168.1.40", None).unwrap(),
            "192.168.1.40:5540".parse::<SocketAddr>().unwrap()
        );
        assert_eq!(
            parse_host_and_port("192.168.1.40:5542", None).unwrap(),
            "192.168.1.40:5542".parse::<SocketAddr>().unwrap()
        );
        assert_eq!(
            parse_host_and_port("192.168.1.40:5542", Some(5543)).unwrap(),
            "192.168.1.40:5543".parse::<SocketAddr>().unwrap()
        );
        assert_eq!(
            parse_host_and_port("fd00::1", None).unwrap(),
            "[fd00::1]:5540".parse::<SocketAddr>().unwrap()
        );
        assert_eq!(
            parse_host_and_port("[fd00::1]", Some(5544)).unwrap(),
            "[fd00::1]:5544".parse::<SocketAddr>().unwrap()
        );
        assert_eq!(
            parse_host_and_port("[fd00::1]:5541", None).unwrap(),
            "[fd00::1]:5541".parse::<SocketAddr>().unwrap()
        );
        for host in ["fe80::2%5", "[fe80::2%5]:5555"] {
            assert_eq!(parse_host_and_port(host, Some(5556)).unwrap(), "[fe80::2%5]:5556".parse().unwrap());
        }
        assert!(parse_host_and_port("example.com", None).is_err());
        assert!(parse_host_and_port("127.0.0.1:0", None).is_err());
        assert!(parse_host_and_port("127.0.0.1", Some(0)).is_err());
        assert_eq!(
            validate_device_name("  Wohnzimmer Heizkörper  ").unwrap(),
            "Wohnzimmer Heizkörper"
        );
        assert!(validate_device_name("   ").is_err());
        assert!(validate_device_name(&"a".repeat(129)).is_err());
    }
}
