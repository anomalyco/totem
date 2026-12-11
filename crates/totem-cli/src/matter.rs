//! `totem matter`: commission, inspect, list, share and remove native Matter devices.
//!
//! `totem matter parse <code>` runs strictly offline using `totem-matter` and never prints
//! the raw setup passcode. The online commands (`add`, `list`, `share`, `remove`) talk to the
//! hub's owner-only `/matter/controller` request surface (`matter.commission@1`,
//! `matter.nodes@1`, `matter.open_window@1`, `matter.remove_node@1`).

use std::collections::{BTreeMap, BTreeSet};
use std::io::{BufRead, Write};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, SocketAddrV4, SocketAddrV6};
use std::time::Duration;

use clap::{Args, Subcommand};
use serde_json::{json, Value};
use tokio::net::UdpSocket;
use totem_client::{ClientError, MatterDiscoveredNode};
use totem_matter::clusters::administrator_commissioning::CommissioningTimeout;
use totem_matter::discovery::{
    AdvertisedMrp, CommissionableTxt, CommissioningMode, DeviceName, VendorProduct,
};
use totem_matter::ids::{NodeId, ProductId, VendorId};
use totem_matter::onboarding::{
    CommissioningFlow, Discriminator, OnboardingPayload, RendezvousFlags,
};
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

        /// The device's local IPv4 or IPv6 address (discovered via _matterc._udp when omitted)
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
    let parsed_code = parse_onboarding_code(code)?;
    if port == Some(0) {
        return Err(Problem::usage(
            "invalid_port",
            "Port must be between 1 and 65535.",
        ));
    }
    let clean_name = match name {
        Some(raw) => Some(validate_device_name(raw)?),
        None => None,
    };

    let targets: Vec<SocketAddr> = match host {
        Some(raw_host) => vec![parse_host_and_port(raw_host, port)?],
        None => {
            resolve_commission_targets_with_local_fallback(
                hub,
                &parsed_code,
                port,
                || discover_commissionable_nodes(&parsed_code, MDNS_DISCOVERY_TIMEOUT),
            )
            .await?
        }
    };

    let (reply, target) = commission_with_fallback(&targets, |target| {
        let mut req = serde_json::Map::new();
        req.insert("code".to_string(), Value::String(code.trim().to_string()));
        req.insert("host".to_string(), Value::String(target.ip().to_string()));
        req.insert("port".to_string(), Value::from(target.port()));
        if let Some(ref label) = clean_name {
            req.insert("name".to_string(), Value::String(label.clone()));
        }
        send_matter_request(hub, SCHEMA_COMMISSION, Value::Object(req), 45_000)
    })
    .await?;

    if hub.json {
        return json_out(out, &with_ok_true(reply));
    }

    let node_id = reply.get("node_id").and_then(Value::as_u64).unwrap_or(0);
    let address = reply
        .get("address")
        .and_then(Value::as_str)
        .map(sanitize_terminal)
        .unwrap_or_else(|| target.to_string());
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

fn is_retryable_commission_error(code: &str) -> bool {
    matches!(
        code,
        "timeout" | "matter_busy" | "node_unavailable" | "matter_command_failed"
    )
}

async fn commission_with_fallback<F, Fut>(
    targets: &[SocketAddr],
    mut attempt: F,
) -> Result<(Value, SocketAddr), Problem>
where
    F: FnMut(SocketAddr) -> Fut,
    Fut: std::future::Future<Output = Result<Value, Problem>>,
{
    let mut last_err: Option<Problem> = None;
    for (idx, target) in targets.iter().copied().enumerate() {
        match attempt(target).await {
            Ok(reply) => return Ok((reply, target)),
            Err(err) => {
                let has_more = idx + 1 < targets.len();
                if is_retryable_commission_error(err.code.as_str()) && has_more {
                    last_err = Some(err);
                    continue;
                }
                return Err(err);
            }
        }
    }
    Err(last_err.unwrap_or_else(|| {
        Problem::failed("matter_failed", "Could not commission the Matter device.")
    }))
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
const MATTERC_SERVICE_LOWER: &str = "_matterc._udp.local";
const MDNS_PORT: u16 = 5353;
const MDNS_MULTICAST_V4: Ipv4Addr = Ipv4Addr::new(224, 0, 0, 251);
const MDNS_MULTICAST_V6: Ipv6Addr = Ipv6Addr::new(0xff02, 0, 0, 0, 0, 0, 0, 0x00fb);
const MDNS_DISCOVERY_TIMEOUT: Duration = Duration::from_secs(4);
const DNS_TYPE_A: u16 = 1;
const DNS_TYPE_PTR: u16 = 12;
const DNS_TYPE_TXT: u16 = 16;
const DNS_TYPE_AAAA: u16 = 28;
const DNS_TYPE_SRV: u16 = 33;
const BLOCKED_METADATA_V4: [Ipv4Addr; 3] = [
    Ipv4Addr::new(169, 254, 169, 254),
    Ipv4Addr::new(169, 254, 170, 2),
    Ipv4Addr::new(169, 254, 170, 23),
];
const BLOCKED_METADATA_V6: Ipv6Addr = Ipv6Addr::new(0xfd00, 0x0ec2, 0, 0, 0, 0, 0, 0x0254);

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
    let trimmed = raw.trim();
    if let Ok(sock) = trimmed.parse::<SocketAddr>() {
        let port = port_override.unwrap_or(sock.port());
        if port == 0 {
            return Err(Problem::usage(
                "invalid_port",
                "Port must be between 1 and 65535.",
            ));
        }
        return Ok(SocketAddr::new(sock.ip(), port));
    }
    let candidate = if trimmed.starts_with('[') && trimmed.ends_with(']') {
        &trimmed[1..trimmed.len() - 1]
    } else {
        trimmed
    };
    let ip = candidate.parse::<IpAddr>().map_err(|_| {
        Problem::usage(
            "invalid_host",
            format!(
                "Invalid IP address \"{trimmed}\". Give a local IPv4 or IPv6 address, like 192.168.1.40 or fd00::1."
            ),
        )
    })?;
    let port = port_override.unwrap_or(DEFAULT_MATTER_PORT);
    if port == 0 {
        return Err(Problem::usage(
            "invalid_port",
            "Port must be between 1 and 65535.",
        ));
    }
    Ok(SocketAddr::new(ip, port))
}

/// One commissionable Matter node discovered via `_matterc._udp`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CommissionableNode {
    pub instance_name: String,
    pub target_host: Option<String>,
    pub port: u16,
    pub addresses: Vec<IpAddr>,
    pub txt: CommissionableTxt,
}

/// Unique commissionable Matter target resolved from `_matterc._udp`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResolvedCommissionTarget {
    pub instance_name: String,
    pub device_name: Option<String>,
    pub discriminator: u16,
    pub addresses: Vec<SocketAddr>,
}

fn is_allowed_local_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => {
            !BLOCKED_METADATA_V4.contains(&v4)
                && (v4.is_loopback() || v4.is_private() || v4.is_link_local())
        }
        IpAddr::V6(v6) => {
            if let Some(mapped) = v6.to_ipv4_mapped() {
                return is_allowed_local_ip(IpAddr::V4(mapped));
            }
            if v6 == BLOCKED_METADATA_V6 {
                return false;
            }
            if v6.is_loopback() {
                return true;
            }
            let first = v6.segments()[0];
            let is_link_local = (first & 0xffc0) == 0xfe80;
            let is_ula = (first & 0xfe00) == 0xfc00;
            is_link_local || is_ula
        }
    }
}

/// Orders local candidate addresses so routable ULA IPv6 (e.g. Thread mesh) and private IPv4
/// come before loopback and link-local addresses.
fn address_priority(ip: IpAddr) -> u8 {
    match ip {
        IpAddr::V6(v6) if (v6.segments()[0] & 0xfe00) == 0xfc00 => 0, // IPv6 ULA
        IpAddr::V4(v4) if v4.is_private() => 1,                       // RFC1918 IPv4
        IpAddr::V4(v4) if v4.is_loopback() => 2,
        IpAddr::V6(v6) if v6.is_loopback() => 3,
        IpAddr::V4(v4) if v4.is_link_local() => 4,
        IpAddr::V6(_) => 5, // IPv6 link-local (fe80::/10)
        IpAddr::V4(_) => 6,
    }
}

/// Builds a standard RFC 6762 DNS-SD query for `qname` and `qtype`.
pub fn build_mdns_query(qname: &str, qtype: u16, unicast_response: bool) -> Vec<u8> {
    let mut pkt = Vec::with_capacity(64);
    // Header: ID=0, Flags=0 (standard query), QDCOUNT=1, AN=0, NS=0, AR=0.
    pkt.extend_from_slice(&[0x00, 0x00, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00]);
    for label in qname.trim_end_matches('.').split('.') {
        if label.is_empty() || label.len() > 63 {
            continue;
        }
        pkt.push(label.len() as u8);
        pkt.extend_from_slice(label.as_bytes());
    }
    pkt.push(0);
    pkt.extend_from_slice(&qtype.to_be_bytes());
    let qclass: u16 = if unicast_response { 0x8001 } else { 0x0001 };
    pkt.extend_from_slice(&qclass.to_be_bytes());
    pkt
}

#[derive(Debug, Default)]
struct PendingService {
    port: Option<u16>,
    target_host: Option<String>,
    txt_entries: Vec<(String, String)>,
    has_txt: bool,
}

/// Stateful accumulator merging mDNS PTR, SRV, TXT, A, and AAAA records across packets.
#[derive(Debug, Default)]
pub struct MdnsAccumulator {
    instances: BTreeSet<String>,
    services: BTreeMap<String, PendingService>,
    host_ips: BTreeMap<String, BTreeSet<IpAddr>>,
}

impl MdnsAccumulator {
    /// Creates an empty mDNS accumulator.
    pub fn new() -> Self {
        Self::default()
    }

    /// Parses one raw mDNS UDP datagram and merges any `_matterc._udp` records into state.
    pub fn feed_packet(&mut self, packet: &[u8]) {
        if packet.len() < 12 {
            return;
        }
        let qdcount = u16::from_be_bytes([packet[4], packet[5]]) as usize;
        let ancount = u16::from_be_bytes([packet[6], packet[7]]) as usize;
        let nscount = u16::from_be_bytes([packet[8], packet[9]]) as usize;
        let arcount = u16::from_be_bytes([packet[10], packet[11]]) as usize;

        let mut pos = 12usize;
        for _ in 0..qdcount {
            let Some((_, next)) = read_dns_name(packet, pos) else {
                return;
            };
            if next.saturating_add(4) > packet.len() {
                return;
            }
            pos = next + 4;
        }

        let total_rrs = ancount.saturating_add(nscount).saturating_add(arcount);
        for _ in 0..total_rrs {
            let Some((raw_name, next)) = read_dns_name(packet, pos) else {
                return;
            };
            if next.saturating_add(10) > packet.len() {
                return;
            }
            let rtype = u16::from_be_bytes([packet[next], packet[next + 1]]);
            let ttl = u32::from_be_bytes([
                packet[next + 4],
                packet[next + 5],
                packet[next + 6],
                packet[next + 7],
            ]);
            let rdlen = u16::from_be_bytes([packet[next + 8], packet[next + 9]]) as usize;
            let rdata_start = next + 10;
            let rdata_end = rdata_start.saturating_add(rdlen);
            if rdata_end > packet.len() {
                return;
            }
            pos = rdata_end;

            if ttl == 0 {
                continue;
            }

            let norm_name = normalize_dns_name(&raw_name);
            match rtype {
                DNS_TYPE_PTR => {
                    if norm_name == MATTERC_SERVICE_LOWER {
                        if let Some((target, _)) = read_dns_name(packet, rdata_start) {
                            let norm_target = normalize_dns_name(&target);
                            if norm_target.ends_with(&format!(".{MATTERC_SERVICE_LOWER}")) {
                                self.instances.insert(norm_target.clone());
                                self.services.entry(norm_target).or_default();
                            }
                        }
                    }
                }
                DNS_TYPE_SRV => {
                    if norm_name.ends_with(&format!(".{MATTERC_SERVICE_LOWER}")) && rdlen >= 6 {
                        let port =
                            u16::from_be_bytes([packet[rdata_start + 4], packet[rdata_start + 5]]);
                        if let Some((target, _)) = read_dns_name(packet, rdata_start + 6) {
                            self.instances.insert(norm_name.clone());
                            let svc = self.services.entry(norm_name).or_default();
                            svc.port = Some(port);
                            svc.target_host = Some(normalize_dns_name(&target));
                        }
                    }
                }
                DNS_TYPE_TXT => {
                    if norm_name.ends_with(&format!(".{MATTERC_SERVICE_LOWER}")) {
                        let entries = parse_txt_rdata(&packet[rdata_start..rdata_end]);
                        self.instances.insert(norm_name.clone());
                        let svc = self.services.entry(norm_name).or_default();
                        svc.txt_entries = entries;
                        svc.has_txt = true;
                    }
                }
                DNS_TYPE_A if rdlen == 4 => {
                    let ip = IpAddr::V4(Ipv4Addr::new(
                        packet[rdata_start],
                        packet[rdata_start + 1],
                        packet[rdata_start + 2],
                        packet[rdata_start + 3],
                    ));
                    if is_allowed_local_ip(ip) {
                        self.host_ips.entry(norm_name).or_default().insert(ip);
                    }
                }
                DNS_TYPE_AAAA if rdlen == 16 => {
                    let mut octets = [0u8; 16];
                    octets.copy_from_slice(&packet[rdata_start..rdata_end]);
                    let raw = Ipv6Addr::from(octets);
                    let normalized = match raw.to_ipv4_mapped() {
                        Some(v4) => IpAddr::V4(v4),
                        None => IpAddr::V6(raw),
                    };
                    if is_allowed_local_ip(normalized) {
                        self.host_ips
                            .entry(norm_name)
                            .or_default()
                            .insert(normalized);
                    }
                }
                _ => {}
            }
        }
    }

    /// Returns instance names that still need SRV or TXT resolution.
    fn unresolved_instances(&self) -> Vec<String> {
        self.instances
            .iter()
            .filter(|name| {
                self.services
                    .get(*name)
                    .is_none_or(|s| s.target_host.is_none() || !s.has_txt)
            })
            .cloned()
            .collect()
    }

    /// Returns SRV target hostnames that do not yet have any local A/AAAA address.
    fn unresolved_hosts(&self) -> Vec<String> {
        self.services
            .values()
            .filter_map(|s| s.target_host.as_ref())
            .filter(|host| self.host_ips.get(*host).is_none_or(BTreeSet::is_empty))
            .cloned()
            .collect::<BTreeSet<_>>()
            .into_iter()
            .collect()
    }

    /// Produces all resolved `_matterc._udp` commissionable nodes with valid TXT records.
    pub fn commissionable_nodes(&self) -> Vec<CommissionableNode> {
        let mut out = Vec::new();
        for (instance, svc) in &self.services {
            if !svc.has_txt {
                continue;
            }
            let Ok(txt) = CommissionableTxt::parse(
                svc.txt_entries
                    .iter()
                    .map(|(k, v)| (k.as_str(), v.as_str())),
            ) else {
                continue;
            };
            let mut addresses: Vec<IpAddr> = svc
                .target_host
                .as_ref()
                .and_then(|h| self.host_ips.get(h))
                .map(|set| set.iter().copied().collect())
                .unwrap_or_default();
            addresses.sort_by_key(|ip| (address_priority(*ip), ip.to_string()));
            addresses.dedup();
            let port = svc
                .port
                .filter(|&p| p != 0)
                .unwrap_or(DEFAULT_MATTER_PORT);
            out.push(CommissionableNode {
                instance_name: instance.clone(),
                target_host: svc.target_host.clone(),
                port,
                addresses,
                txt,
            });
        }
        out
    }
}

fn normalize_dns_name(raw: &str) -> String {
    raw.trim_end_matches('.').to_ascii_lowercase()
}

fn read_dns_name(packet: &[u8], start: usize) -> Option<(String, usize)> {
    let mut labels = Vec::new();
    let mut pos = start;
    let mut next_after_name: Option<usize> = None;
    let mut jumps = 0usize;

    loop {
        if pos >= packet.len() {
            return None;
        }
        let len = packet[pos];
        if len == 0 {
            let end = next_after_name.unwrap_or(pos + 1);
            return Some((labels.join("."), end));
        }
        if (len & 0xC0) == 0xC0 {
            if pos + 1 >= packet.len() || jumps >= 32 {
                return None;
            }
            let ptr = ((usize::from(len & 0x3F)) << 8) | usize::from(packet[pos + 1]);
            if ptr >= packet.len() {
                return None;
            }
            if next_after_name.is_none() {
                next_after_name = Some(pos + 2);
            }
            pos = ptr;
            jumps += 1;
            continue;
        }
        if (len & 0xC0) != 0 {
            return None;
        }
        let label_len = usize::from(len);
        let label_start = pos + 1;
        let label_end = label_start.checked_add(label_len)?;
        if label_end > packet.len() {
            return None;
        }
        let label = std::str::from_utf8(&packet[label_start..label_end]).ok()?;
        labels.push(label.to_string());
        pos = label_end;
    }
}

fn parse_txt_rdata(rdata: &[u8]) -> Vec<(String, String)> {
    let mut out = Vec::new();
    let mut pos = 0usize;
    while pos < rdata.len() {
        let len = usize::from(rdata[pos]);
        pos += 1;
        let end = pos.saturating_add(len);
        if end > rdata.len() {
            break;
        }
        if let Ok(entry) = std::str::from_utf8(&rdata[pos..end]) {
            if let Some((k, v)) = entry.split_once('=') {
                out.push((k.to_string(), v.to_string()));
            }
        }
        pos = end;
    }
    out
}

/// Filters discovered `_matterc._udp` nodes matching `payload`'s discriminator (and vendor/product
/// IDs when present and needed to disambiguate).
pub fn match_commissionable_nodes<'a>(
    payload: &OnboardingPayload,
    nodes: &'a [CommissionableNode],
) -> Vec<&'a CommissionableNode> {
    let mut matched: Vec<&'a CommissionableNode> = nodes
        .iter()
        .filter(|node| !node.addresses.is_empty())
        .filter(|node| match payload {
            OnboardingPayload::Qr(qr) => node.txt.discriminator == qr.discriminator,
            OnboardingPayload::Manual(manual) => {
                node.txt.discriminator.short() == manual.discriminator
            }
        })
        .collect();

    // Prefer nodes actively advertising commissioning mode (CM=1 or CM=2).
    if matched
        .iter()
        .any(|n| n.txt.commissioning_mode != CommissioningMode::Disabled)
    {
        matched.retain(|n| n.txt.commissioning_mode != CommissioningMode::Disabled);
    }

    // If multiple nodes match, narrow by Vendor ID / Product ID when the setup code specifies them.
    if matched.len() > 1 {
        let expected_vp = match payload {
            OnboardingPayload::Qr(qr) if qr.vendor_id.get() != 0 => {
                Some((qr.vendor_id, (qr.product_id.get() != 0).then_some(qr.product_id)))
            }
            OnboardingPayload::Manual(manual) => manual
                .vendor_product
                .map(|(v, p)| (v, Some(p))),
            _ => None,
        };
        if let Some((vid, maybe_pid)) = expected_vp {
            let vp_matched: Vec<&'a CommissionableNode> = matched
                .iter()
                .copied()
                .filter(|n| {
                    n.txt.vendor_product.is_some_and(|vp| {
                        vp.vendor_id == vid
                            && match (maybe_pid, vp.product_id) {
                                (Some(ep), Some(ap)) => ep == ap,
                                _ => true,
                            }
                    })
                })
                .collect();
            if !vp_matched.is_empty() {
                matched = vp_matched;
            }
        }
    }

    matched
}

/// Selects a single commissionable Matter target matching `payload`, or returns a clear
/// user-facing [`Problem`] when none or multiple distinct nodes match.
pub fn select_commissionable_target(
    payload: &OnboardingPayload,
    nodes: &[CommissionableNode],
    port_override: Option<u16>,
) -> Result<ResolvedCommissionTarget, Problem> {
    let matches = match_commissionable_nodes(payload, nodes);
    match matches.as_slice() {
        [] => {
            let disc_desc = match payload {
                OnboardingPayload::Qr(qr) => format!("discriminator {}", qr.discriminator.get()),
                OnboardingPayload::Manual(m) => {
                    format!("short discriminator {}", m.discriminator.get())
                }
            };
            Err(Problem::failed(
                "matter_not_found",
                format!(
                    "No Matter device in pairing mode was found on the local network matching {disc_desc}. Put the device in pairing mode and try again, or pass --address <IP>."
                ),
            ))
        }
        [one] => {
            let port = port_override.unwrap_or(one.port);
            if port == 0 {
                return Err(Problem::usage(
                    "invalid_port",
                    "Port must be between 1 and 65535.",
                ));
            }
            let addresses = one
                .addresses
                .iter()
                .map(|ip| SocketAddr::new(*ip, port))
                .collect();
            Ok(ResolvedCommissionTarget {
                instance_name: one.instance_name.clone(),
                device_name: one
                    .txt
                    .device_name
                    .as_ref()
                    .map(|n| n.as_str().to_string()),
                discriminator: one.txt.discriminator.get(),
                addresses,
            })
        }
        many => {
            let summary: Vec<String> = many
                .iter()
                .map(|n| {
                    let addr = n
                        .addresses
                        .first()
                        .map(ToString::to_string)
                        .unwrap_or_else(|| "?".to_string());
                    let label = n
                        .txt
                        .device_name
                        .as_ref()
                        .map(|d| format!("{} ", sanitize_terminal(d.as_str())))
                        .unwrap_or_default();
                    format!("{label}({addr}:{}, discriminator {})", n.port, n.txt.discriminator.get())
                })
                .collect();
            Err(Problem::usage(
                "ambiguous_matter_device",
                format!(
                    "Multiple Matter devices in pairing mode matched this code: {}. Pass --address <IP> (or use the QR code) to choose one.",
                    summary.join(", ")
                ),
            ))
        }
    }
}

/// Builds link-local IPv6 mDNS multicast targets (`[ff02::fb%<if_index>]:5353`) for every
/// active, non-loopback, non-point-to-point IPv6 interface on this host.
///
/// Sending to `ff02::fb` with `scope_id = 0` fails with `EHOSTUNREACH` on macOS, so each
/// active IPv6 interface must be queried with its concrete interface index.
pub fn ipv6_mdns_targets_from_interfaces(interfaces: &[if_addrs::Interface]) -> Vec<SocketAddrV6> {
    let mut indices = BTreeSet::new();
    for iface in interfaces {
        if iface.is_loopback() || !iface.is_oper_up() || iface.is_p2p() {
            continue;
        }
        if matches!(iface.addr, if_addrs::IfAddr::V6(_)) {
            if let Some(index) = iface.index.filter(|&idx| idx != 0) {
                indices.insert(index);
            }
        }
    }
    indices
        .into_iter()
        .map(|scope_id| SocketAddrV6::new(MDNS_MULTICAST_V6, MDNS_PORT, 0, scope_id))
        .collect()
}

/// One failed local mDNS multicast probe send attempt.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MdnsSendError {
    pub target: SocketAddr,
    pub kind: std::io::ErrorKind,
    pub raw_os_error: Option<i32>,
    pub detail: String,
}

impl MdnsSendError {
    pub fn from_io(target: SocketAddr, err: &std::io::Error) -> Self {
        Self {
            target,
            kind: err.kind(),
            raw_os_error: err.raw_os_error(),
            detail: err.to_string(),
        }
    }

    fn looks_like_local_network_block(&self) -> bool {
        matches!(
            self.kind,
            std::io::ErrorKind::PermissionDenied
                | std::io::ErrorKind::HostUnreachable
                | std::io::ErrorKind::NetworkUnreachable
        ) || matches!(self.raw_os_error, Some(1 | 13 | 65 | 113))
    }
}

/// Formats a clear, actionable error when zero local mDNS discovery probes could be sent.
pub fn format_mdns_send_failure(errors: &[MdnsSendError]) -> Problem {
    let summary = if errors.is_empty() {
        "no local IPv4 or active IPv6 network interface was available".to_string()
    } else {
        errors
            .iter()
            .take(3)
            .map(|e| format!("{} ({})", e.target, sanitize_terminal(&e.detail)))
            .collect::<Vec<_>>()
            .join("; ")
    };
    let blocked = errors
        .iter()
        .any(MdnsSendError::looks_like_local_network_block);
    let hint = if blocked {
        "On macOS, the app or terminal running totem may not have Local Network permission (System Settings > Privacy & Security > Local Network). Make sure the Totem hub is running so discovery can run through it, or pass --host <IP> directly."
    } else {
        "Make sure this computer is on the same local network as the device, let the running Totem hub handle discovery, or pass --host <IP> directly."
    };
    Problem::failed(
        "matter_discovery_failed",
        format!("Could not send local Matter discovery (mDNS) queries: {summary}. {hint}"),
    )
}

/// Converts hub-discovered DTOs (`GET /v1/admin/matter/discover`) into local
/// [`CommissionableNode`] records with non-local/metadata IPs filtered and addresses prioritized.
fn commissionable_nodes_from_hub(nodes: &[MatterDiscoveredNode]) -> Vec<CommissionableNode> {
    let mut out = Vec::with_capacity(nodes.len());
    for node in nodes {
        let Ok(discriminator) = Discriminator::new(node.discriminator) else {
            continue;
        };
        let commissioning_mode = match node.commissioning_mode {
            Some(1) => CommissioningMode::Basic,
            Some(2) => CommissioningMode::Enhanced,
            _ => CommissioningMode::Disabled,
        };
        let vendor_product = node
            .vendor_id
            .filter(|&vid| vid != 0)
            .map(|vid| VendorProduct {
                vendor_id: VendorId::new(vid),
                product_id: node.product_id.filter(|&pid| pid != 0).map(ProductId::new),
            });
        let device_name = node.device_name.as_deref().and_then(DeviceName::new);
        let mut addresses: Vec<IpAddr> = node
            .addresses
            .iter()
            .filter_map(|raw| raw.trim().parse::<IpAddr>().ok())
            .map(|ip| match ip {
                IpAddr::V6(v6) => match v6.to_ipv4_mapped() {
                    Some(v4) => IpAddr::V4(v4),
                    None => IpAddr::V6(v6),
                },
                other => other,
            })
            .filter(|ip| is_allowed_local_ip(*ip))
            .collect();
        addresses.sort_by_key(|ip| (address_priority(*ip), ip.to_string()));
        addresses.dedup();
        let port = if node.port == 0 {
            DEFAULT_MATTER_PORT
        } else {
            node.port
        };
        out.push(CommissionableNode {
            instance_name: node.instance.clone(),
            target_host: (!node.host.trim().is_empty()).then(|| node.host.clone()),
            port,
            addresses,
            txt: CommissionableTxt {
                discriminator,
                commissioning_mode,
                vendor_product,
                device_type: None,
                device_name,
                pairing_hint: None,
                mrp: AdvertisedMrp::default(),
            },
        });
    }
    out
}

/// Resolves commissioning target addresses hub-first via `GET /v1/admin/matter/discover`,
/// falling back cleanly to local mDNS discovery only when an older hub returns 404 or 501.
async fn resolve_commission_targets_with_local_fallback<F, Fut>(
    hub: &Hub,
    parsed_code: &OnboardingPayload,
    port: Option<u16>,
    local_discover: F,
) -> Result<Vec<SocketAddr>, Problem>
where
    F: FnOnce() -> Fut,
    Fut: std::future::Future<Output = Result<Vec<CommissionableNode>, Problem>>,
{
    // QR codes carry a full 12-bit discriminator; manual codes carry only a 4-bit short
    // discriminator (0..=15), so request all commissionable nodes and match locally by short
    // discriminator and vendor/product ID.
    let query_discriminator = match parsed_code {
        OnboardingPayload::Qr(qr) => Some(qr.discriminator.get()),
        OnboardingPayload::Manual(_) => None,
    };

    match hub
        .client
        .discover_matter_commissionable(query_discriminator, None)
        .await
    {
        Ok(resp) => {
            let nodes = commissionable_nodes_from_hub(&resp.nodes);
            match select_commissionable_target(parsed_code, &nodes, port) {
                Ok(resolved) => Ok(resolved.addresses),
                Err(problem)
                    if problem.code == "matter_not_found" && !resp.warnings.is_empty() =>
                {
                    let warnings: Vec<String> = resp
                        .warnings
                        .iter()
                        .map(|w| sanitize_terminal(w).trim().to_string())
                        .filter(|w| !w.is_empty())
                        .collect();
                    if warnings.is_empty() {
                        Err(problem)
                    } else {
                        Err(Problem::failed(
                            "matter_discovery_failed",
                            format!(
                                "{} Hub discovery warnings: {}",
                                problem.message,
                                warnings.join("; ")
                            ),
                        ))
                    }
                }
                Err(problem) => Err(problem),
            }
        }
        Err(ClientError::Api {
            status: 404 | 501, ..
        }) => {
            let discovered = local_discover().await?;
            let resolved = select_commissionable_target(parsed_code, &discovered, port)?;
            Ok(resolved.addresses)
        }
        Err(ClientError::Api { status: 403, .. }) => Err(Problem::new(
            Exit::NotAllowed,
            "not_allowed",
            "Only the hub's owner can manage Matter devices. Ask the hub's owner for access.",
        )),
        Err(err) => Err(hub.problem(&err)),
    }
}

async fn send_mdns_probe(
    sock_v4: Option<&UdpSocket>,
    sock_v6: Option<&UdpSocket>,
    ipv6_targets: &[SocketAddrV6],
    qname: &str,
    qtype: u16,
) -> (usize, Vec<MdnsSendError>) {
    let pkt = build_mdns_query(qname, qtype, true);
    let mut sent = 0usize;
    let mut errors = Vec::new();

    if let Some(s) = sock_v4 {
        let target = SocketAddr::V4(SocketAddrV4::new(MDNS_MULTICAST_V4, MDNS_PORT));
        match s.send_to(&pkt, target).await {
            Ok(_) => sent += 1,
            Err(err) => errors.push(MdnsSendError::from_io(target, &err)),
        }
    }
    if let Some(s) = sock_v6 {
        for &target_v6 in ipv6_targets {
            let target = SocketAddr::V6(target_v6);
            match s.send_to(&pkt, target).await {
                Ok(_) => sent += 1,
                Err(err) => errors.push(MdnsSendError::from_io(target, &err)),
            }
        }
    }

    (sent, errors)
}

async fn discover_commissionable_nodes(
    payload: &OnboardingPayload,
    timeout: Duration,
) -> Result<Vec<CommissionableNode>, Problem> {
    let mut bind_errors = Vec::new();
    let v4_bind = SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::UNSPECIFIED, 0));
    let sock_v4 = match UdpSocket::bind(v4_bind).await {
        Ok(s) => Some(s),
        Err(err) => {
            bind_errors.push(MdnsSendError::from_io(v4_bind, &err));
            None
        }
    };
    let v6_bind = SocketAddr::V6(SocketAddrV6::new(Ipv6Addr::UNSPECIFIED, 0, 0, 0));
    let sock_v6 = match UdpSocket::bind(v6_bind).await {
        Ok(s) => Some(s),
        Err(err) => {
            bind_errors.push(MdnsSendError::from_io(v6_bind, &err));
            None
        }
    };

    if sock_v4.is_none() && sock_v6.is_none() {
        return Err(format_mdns_send_failure(&bind_errors));
    }

    let ipv6_targets = if_addrs::get_if_addrs()
        .map(|ifaces| ipv6_mdns_targets_from_interfaces(&ifaces))
        .unwrap_or_default();

    let (initial_sent, initial_errors) = send_mdns_probe(
        sock_v4.as_ref(),
        sock_v6.as_ref(),
        &ipv6_targets,
        MATTERC_SERVICE_LOWER,
        DNS_TYPE_PTR,
    )
    .await;

    if initial_sent == 0 {
        let mut combined = initial_errors;
        if combined.is_empty() {
            combined = bind_errors;
        }
        return Err(format_mdns_send_failure(&combined));
    }

    let mut acc = MdnsAccumulator::new();
    let mut queried_instances: BTreeSet<String> = BTreeSet::new();
    let mut queried_hosts: BTreeSet<String> = BTreeSet::new();
    let mut buf4 = vec![0u8; 4096];
    let mut buf6 = vec![0u8; 4096];

    let start = tokio::time::Instant::now();
    let deadline = start + timeout;
    let mut requery_at = start + Duration::from_millis(800);
    let mut settle_deadline: Option<tokio::time::Instant> = None;

    loop {
        let now = tokio::time::Instant::now();
        let effective_deadline = settle_deadline.map_or(deadline, |s| s.min(deadline));
        if now >= effective_deadline {
            break;
        }
        let next_tick = effective_deadline.min(requery_at);
        let wait = next_tick.saturating_duration_since(now);

        tokio::select! {
            res = async {
                match sock_v4.as_ref() {
                    Some(s) => s.recv_from(&mut buf4).await,
                    None => std::future::pending().await,
                }
            } => {
                if let Ok((len, _)) = res {
                    acc.feed_packet(&buf4[..len]);
                }
            }
            res = async {
                match sock_v6.as_ref() {
                    Some(s) => s.recv_from(&mut buf6).await,
                    None => std::future::pending().await,
                }
            } => {
                if let Ok((len, _)) = res {
                    acc.feed_packet(&buf6[..len]);
                }
            }
            () = tokio::time::sleep(wait) => {
                let now = tokio::time::Instant::now();
                if now >= requery_at && settle_deadline.is_none() {
                    let _ = send_mdns_probe(
                        sock_v4.as_ref(),
                        sock_v6.as_ref(),
                        &ipv6_targets,
                        MATTERC_SERVICE_LOWER,
                        DNS_TYPE_PTR,
                    )
                    .await;
                    requery_at = deadline;
                }
            }
        }

        for inst in acc.unresolved_instances() {
            if queried_instances.insert(inst.clone()) {
                let _ = send_mdns_probe(
                    sock_v4.as_ref(),
                    sock_v6.as_ref(),
                    &ipv6_targets,
                    &inst,
                    DNS_TYPE_SRV,
                )
                .await;
                let _ = send_mdns_probe(
                    sock_v4.as_ref(),
                    sock_v6.as_ref(),
                    &ipv6_targets,
                    &inst,
                    DNS_TYPE_TXT,
                )
                .await;
            }
        }
        for host in acc.unresolved_hosts() {
            if queried_hosts.insert(host.clone()) {
                let _ = send_mdns_probe(
                    sock_v4.as_ref(),
                    sock_v6.as_ref(),
                    &ipv6_targets,
                    &host,
                    DNS_TYPE_AAAA,
                )
                .await;
                let _ = send_mdns_probe(
                    sock_v4.as_ref(),
                    sock_v6.as_ref(),
                    &ipv6_targets,
                    &host,
                    DNS_TYPE_A,
                )
                .await;
            }
        }

        if settle_deadline.is_none() {
            let nodes = acc.commissionable_nodes();
            if !match_commissionable_nodes(payload, &nodes).is_empty() {
                settle_deadline = Some(tokio::time::Instant::now() + Duration::from_millis(300));
            }
        }
    }

    Ok(acc.commissionable_nodes())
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

    fn encode_dns_name(name: &str) -> Vec<u8> {
        let mut out = Vec::new();
        for label in name.trim_end_matches('.').split('.') {
            out.push(label.len() as u8);
            out.extend_from_slice(label.as_bytes());
        }
        out.push(0);
        out
    }

    fn push_rr(pkt: &mut Vec<u8>, name: &str, rtype: u16, ttl: u32, rdata: &[u8]) {
        pkt.extend_from_slice(&encode_dns_name(name));
        pkt.extend_from_slice(&rtype.to_be_bytes());
        pkt.extend_from_slice(&1u16.to_be_bytes()); // IN
        pkt.extend_from_slice(&ttl.to_be_bytes());
        pkt.extend_from_slice(&(rdata.len() as u16).to_be_bytes());
        pkt.extend_from_slice(rdata);
    }

    fn build_matterc_response_packet(
        instance: &str,
        host: &str,
        port: u16,
        txt_entries: &[&str],
        ips: &[IpAddr],
    ) -> Vec<u8> {
        let full_instance = format!("{instance}._matterc._udp.local");
        let rr_count = 3 + ips.len();
        let mut pkt = vec![
            0x00,
            0x00,
            0x84,
            0x00, // QR=1, AA=1
            0x00,
            0x00,
            0x00,
            rr_count as u8,
            0x00,
            0x00,
            0x00,
            0x00,
        ];
        // PTR
        push_rr(
            &mut pkt,
            "_matterc._udp.local",
            DNS_TYPE_PTR,
            120,
            &encode_dns_name(&full_instance),
        );
        // SRV
        let mut srv = Vec::new();
        srv.extend_from_slice(&0u16.to_be_bytes());
        srv.extend_from_slice(&0u16.to_be_bytes());
        srv.extend_from_slice(&port.to_be_bytes());
        srv.extend_from_slice(&encode_dns_name(host));
        push_rr(&mut pkt, &full_instance, DNS_TYPE_SRV, 120, &srv);
        // TXT
        let mut txt = Vec::new();
        for entry in txt_entries {
            txt.push(entry.len() as u8);
            txt.extend_from_slice(entry.as_bytes());
        }
        push_rr(&mut pkt, &full_instance, DNS_TYPE_TXT, 120, &txt);
        // A / AAAA
        for ip in ips {
            match ip {
                IpAddr::V4(v4) => push_rr(&mut pkt, host, DNS_TYPE_A, 120, &v4.octets()),
                IpAddr::V6(v6) => push_rr(&mut pkt, host, DNS_TYPE_AAAA, 120, &v6.octets()),
            }
        }
        pkt
    }

    #[test]
    fn mdns_accumulator_parses_matterc_filters_non_local_ips_and_orders_addresses() {
        let query = build_mdns_query("_matterc._udp.local", DNS_TYPE_PTR, true);
        assert!(query.len() > 16);
        assert_eq!(&query[query.len() - 4..], &[0x00, 0x0C, 0x80, 0x01]);

        let pkt = build_matterc_response_packet(
            "DEV1234",
            "thermostat.local",
            5541,
            &["D=3840", "CM=1", "VP=65521+1", "DN=Smart Thermostat"],
            &[
                "fe80::1234".parse().unwrap(),
                "8.8.8.8".parse().unwrap(),
                "169.254.169.254".parse().unwrap(),
                "fd00:ec2::254".parse().unwrap(),
                "fd12:3456:789a::42".parse().unwrap(),
                "192.168.1.55".parse().unwrap(),
            ],
        );

        let mut acc = MdnsAccumulator::new();
        acc.feed_packet(&pkt);
        // Cyclic pointer / truncated garbage never panics.
        acc.feed_packet(&[0, 0, 0x84, 0, 0, 0, 0, 1, 0, 0, 0, 0, 0xC0, 0x0C]);

        let nodes = acc.commissionable_nodes();
        assert_eq!(nodes.len(), 1);
        let node = &nodes[0];
        assert_eq!(node.port, 5541);
        assert_eq!(node.txt.discriminator.get(), 3840);
        assert_eq!(node.txt.commissioning_mode, CommissioningMode::Basic);
        // Public and cloud metadata IPs dropped; ULA IPv6 first, private IPv4 second, link-local last.
        assert_eq!(
            node.addresses,
            vec![
                "fd12:3456:789a::42".parse::<IpAddr>().unwrap(),
                "192.168.1.55".parse::<IpAddr>().unwrap(),
                "fe80::1234".parse::<IpAddr>().unwrap(),
            ]
        );
    }

    #[test]
    fn discriminator_matching_resolves_qr_manual_and_detects_ambiguous_or_missing() {
        let passcode = Passcode::new(2020_2021).unwrap();
        let disc_a = Discriminator::new(3840).unwrap(); // short = 15
        let disc_b = Discriminator::new(3841).unwrap(); // short = 15 (same short!)
        let disc_c = Discriminator::new(1024).unwrap(); // short = 4

        let mut acc = MdnsAccumulator::new();
        acc.feed_packet(&build_matterc_response_packet(
            "DEV-A",
            "dev-a.local",
            5540,
            &["D=3840", "CM=1", "VP=65521+32768", "DN=Thermostat A"],
            &["fd11::1".parse().unwrap()],
        ));
        acc.feed_packet(&build_matterc_response_packet(
            "DEV-B",
            "dev-b.local",
            5541,
            &["D=3841", "CM=2", "VP=65522+32769", "DN=Sensor B"],
            &["fd11::2".parse().unwrap()],
        ));
        acc.feed_packet(&build_matterc_response_packet(
            "DEV-C",
            "dev-c.local",
            5540,
            &["D=1024", "CM=1", "DN=Lamp C"],
            &["192.168.1.77".parse().unwrap()],
        ));
        let nodes = acc.commissionable_nodes();
        assert_eq!(nodes.len(), 3);

        // 1. QR code matches exact 12-bit discriminator (3840), ignoring 3841.
        let qr_a = OnboardingPayload::Qr(QrPayload {
            vendor_id: VendorId::new(0xFFF1),
            product_id: ProductId::new(0x8000),
            commissioning_flow: CommissioningFlow::Standard,
            rendezvous: RendezvousFlags::ON_NETWORK,
            discriminator: disc_a,
            passcode,
            extensions: Vec::new(),
        });
        let resolved = select_commissionable_target(&qr_a, &nodes, None).unwrap();
        assert_eq!(resolved.discriminator, 3840);
        assert_eq!(resolved.addresses, vec!["[fd11::1]:5540".parse().unwrap()]);
        assert_eq!(resolved.device_name.as_deref(), Some("Thermostat A"));

        // 2. 11-digit manual code with short discriminator 4 uniquely matches DEV-C (1024).
        let manual_c = OnboardingPayload::Manual(ManualPairingCode {
            discriminator: disc_c.short(),
            passcode,
            vendor_product: None,
        });
        let resolved_c = select_commissionable_target(&manual_c, &nodes, Some(5549)).unwrap();
        assert_eq!(resolved_c.discriminator, 1024);
        assert_eq!(
            resolved_c.addresses,
            vec!["192.168.1.77:5549".parse().unwrap()]
        );

        // 3. 11-digit manual code with short discriminator 15 matches both 3840 and 3841 -> ambiguous.
        let manual_ambig = OnboardingPayload::Manual(ManualPairingCode {
            discriminator: disc_a.short(),
            passcode,
            vendor_product: None,
        });
        let err_ambig = select_commissionable_target(&manual_ambig, &nodes, None).unwrap_err();
        assert_eq!(err_ambig.code, "ambiguous_matter_device");

        // 4. 21-digit manual code with VID+PID disambiguates short discriminator 15 -> DEV-B.
        let manual_21_b = OnboardingPayload::Manual(ManualPairingCode {
            discriminator: disc_b.short(),
            passcode,
            vendor_product: Some((VendorId::new(65522), ProductId::new(32769))),
        });
        let resolved_b = select_commissionable_target(&manual_21_b, &nodes, None).unwrap();
        assert_eq!(resolved_b.discriminator, 3841);
        assert_eq!(resolved_b.addresses, vec!["[fd11::2]:5541".parse().unwrap()]);

        // 5. Missing discriminator -> matter_not_found.
        let qr_missing = OnboardingPayload::Qr(QrPayload {
            vendor_id: VendorId::new(0xFFF1),
            product_id: ProductId::new(0x8000),
            commissioning_flow: CommissioningFlow::Standard,
            rendezvous: RendezvousFlags::ON_NETWORK,
            discriminator: Discriminator::new(2222).unwrap(),
            passcode,
            extensions: Vec::new(),
        });
        let err_missing = select_commissionable_target(&qr_missing, &nodes, None).unwrap_err();
        assert_eq!(err_missing.code, "matter_not_found");
    }

    #[tokio::test]
    async fn commission_with_fallback_retries_timeout_and_aborts_on_non_retryable() {
        let targets: Vec<SocketAddr> = vec![
            "[fd12:3456:789a::42]:5540".parse().unwrap(),
            "192.168.1.55:5540".parse().unwrap(),
        ];

        // 1. Timeout on first candidate falls back to second candidate and succeeds.
        let mut tried = Vec::new();
        let (reply, chosen) = commission_with_fallback(&targets, |addr| {
            tried.push(addr);
            async move {
                if addr.is_ipv6() {
                    Err(Problem::failed("timeout", "commissioning timed out"))
                } else {
                    Ok(serde_json::json!({ "node_id": 7 }))
                }
            }
        })
        .await
        .unwrap();
        assert_eq!(tried, targets);
        assert_eq!(chosen, targets[1]);
        assert_eq!(reply["node_id"], serde_json::json!(7));

        // 2. Non-retryable error aborts immediately without trying remaining addresses.
        let mut tried = Vec::new();
        let err = commission_with_fallback(&targets, |addr| {
            tried.push(addr);
            async move { Err(Problem::failed("invalid_code", "bad pairing code")) }
        })
        .await
        .unwrap_err();
        assert_eq!(tried, vec![targets[0]]);
        assert_eq!(err.code, "invalid_code");

        // 3. Exhausting all candidates returns the final timeout error.
        let mut tried = Vec::new();
        let err = commission_with_fallback(&targets, |addr| {
            tried.push(addr);
            async move { Err(Problem::failed("timeout", "timed out")) }
        })
        .await
        .unwrap_err();
        assert_eq!(tried, targets);
        assert_eq!(err.code, "timeout");
    }

    async fn spawn_http_once(
        status_line: &'static str,
        body: String,
    ) -> (String, tokio::sync::oneshot::Receiver<String>) {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        use tokio::net::TcpListener;

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let (req_tx, req_rx) = tokio::sync::oneshot::channel();
        tokio::spawn(async move {
            if let Ok((mut stream, _)) = listener.accept().await {
                let mut buf = vec![0u8; 4096];
                let n = stream.read(&mut buf).await.unwrap_or(0);
                let req_line = String::from_utf8_lossy(&buf[..n])
                    .lines()
                    .next()
                    .unwrap_or_default()
                    .to_string();
                let _ = req_tx.send(req_line);
                let resp = format!(
                    "HTTP/1.1 {status_line}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                    body.len(),
                    body
                );
                let _ = stream.write_all(resp.as_bytes()).await;
            }
        });
        (format!("http://{addr}"), req_rx)
    }

    fn test_hub(url: &str) -> Hub {
        Hub {
            client: totem_client::TotemClient::new(url, Some("totem_test_token_12345".into()))
                .unwrap(),
            conn: crate::connect::Connection {
                url: url.to_string(),
                token: Some("totem_test_token_12345".into()),
                source: None,
                problem: None,
                config_problem: None,
            },
            json: false,
        }
    }

    fn test_iface(
        name: &str,
        addr: if_addrs::IfAddr,
        index: Option<u32>,
        oper_status: if_addrs::IfOperStatus,
        is_p2p: bool,
    ) -> if_addrs::Interface {
        if_addrs::Interface {
            name: name.to_string(),
            addr,
            index,
            oper_status,
            is_p2p,
            #[cfg(windows)]
            adapter_name: String::new(),
        }
    }

    #[test]
    fn ipv6_mdns_targets_uses_real_scope_ids_for_active_non_loopback_interfaces() {
        let interfaces = vec![
            // Loopback IPv6 -> skipped
            test_iface(
                "lo0",
                if_addrs::IfAddr::V6(if_addrs::Ifv6Addr {
                    ip: Ipv6Addr::LOCALHOST,
                    netmask: Ipv6Addr::from(u128::MAX),
                    prefixlen: 128,
                    broadcast: None,
                }),
                Some(1),
                if_addrs::IfOperStatus::Up,
                false,
            ),
            // Down interface -> skipped
            test_iface(
                "en1",
                if_addrs::IfAddr::V6(if_addrs::Ifv6Addr {
                    ip: "fe80::2".parse().unwrap(),
                    netmask: "ffff:ffff:ffff:ffff::".parse().unwrap(),
                    prefixlen: 64,
                    broadcast: None,
                }),
                Some(7),
                if_addrs::IfOperStatus::Down,
                false,
            ),
            // Point-to-point VPN tunnel -> skipped
            test_iface(
                "utun0",
                if_addrs::IfAddr::V6(if_addrs::Ifv6Addr {
                    ip: "fe80::3".parse().unwrap(),
                    netmask: "ffff:ffff:ffff:ffff::".parse().unwrap(),
                    prefixlen: 64,
                    broadcast: None,
                }),
                Some(12),
                if_addrs::IfOperStatus::Up,
                true,
            ),
            // IPv4-only interface -> skipped
            test_iface(
                "en2",
                if_addrs::IfAddr::V4(if_addrs::Ifv4Addr {
                    ip: Ipv4Addr::new(192, 168, 1, 10),
                    netmask: Ipv4Addr::new(255, 255, 255, 0),
                    prefixlen: 24,
                    broadcast: Some(Ipv4Addr::new(192, 168, 1, 255)),
                }),
                Some(9),
                if_addrs::IfOperStatus::Up,
                false,
            ),
            // Active en0 with two IPv6 addresses -> deduplicated to one target with scope_id=14
            test_iface(
                "en0",
                if_addrs::IfAddr::V6(if_addrs::Ifv6Addr {
                    ip: "fe80::10".parse().unwrap(),
                    netmask: "ffff:ffff:ffff:ffff::".parse().unwrap(),
                    prefixlen: 64,
                    broadcast: None,
                }),
                Some(14),
                if_addrs::IfOperStatus::Up,
                false,
            ),
            test_iface(
                "en0",
                if_addrs::IfAddr::V6(if_addrs::Ifv6Addr {
                    ip: "fd12:3456::10".parse().unwrap(),
                    netmask: "ffff:ffff:ffff:ffff::".parse().unwrap(),
                    prefixlen: 64,
                    broadcast: None,
                }),
                Some(14),
                if_addrs::IfOperStatus::Up,
                false,
            ),
            // Active bridge0 with scope_id=22
            test_iface(
                "bridge0",
                if_addrs::IfAddr::V6(if_addrs::Ifv6Addr {
                    ip: "fe80::22".parse().unwrap(),
                    netmask: "ffff:ffff:ffff:ffff::".parse().unwrap(),
                    prefixlen: 64,
                    broadcast: None,
                }),
                Some(22),
                if_addrs::IfOperStatus::Up,
                false,
            ),
        ];

        let targets = ipv6_mdns_targets_from_interfaces(&interfaces);
        assert_eq!(
            targets,
            vec![
                SocketAddrV6::new(MDNS_MULTICAST_V6, MDNS_PORT, 0, 14),
                SocketAddrV6::new(MDNS_MULTICAST_V6, MDNS_PORT, 0, 22),
            ]
        );
        for target in &targets {
            assert_ne!(target.scope_id(), 0, "must never use scope_id = 0 for ff02::fb");
        }
    }

    #[test]
    fn mdns_send_failure_reports_os_error_and_macos_local_network_hint() {
        let ehostunreach = std::io::Error::from_raw_os_error(65);
        let errors = vec![
            MdnsSendError::from_io(
                SocketAddr::V4(SocketAddrV4::new(MDNS_MULTICAST_V4, MDNS_PORT)),
                &ehostunreach,
            ),
            MdnsSendError::from_io(
                SocketAddr::V6(SocketAddrV6::new(MDNS_MULTICAST_V6, MDNS_PORT, 0, 14)),
                &ehostunreach,
            ),
        ];

        let problem = format_mdns_send_failure(&errors);
        assert_eq!(problem.code, "matter_discovery_failed");
        assert!(
            !problem.message.contains("No Matter device in pairing mode was found"),
            "must never misreport send failures as not found: {}",
            problem.message
        );
        assert!(
            problem.message.contains("224.0.0.251:5353"),
            "must include target/OS error detail: {}",
            problem.message
        );
        assert!(
            problem.message.contains("Local Network"),
            "must mention macOS Local Network permission: {}",
            problem.message
        );
        assert!(
            problem.message.contains("--host"),
            "must suggest --host workaround: {}",
            problem.message
        );
        assert!(!problem.message.contains('\u{2014}'), "no em dash");
        assert!(!problem.message.contains('\u{00b7}'), "no middle dot");
    }

    #[tokio::test]
    async fn hub_first_discovery_uses_hub_endpoint_surfaces_warnings_and_falls_back_on_404() {
        let passcode = Passcode::new(2020_2021).unwrap();
        let disc = Discriminator::new(3840).unwrap();
        let qr_payload = OnboardingPayload::Qr(QrPayload {
            vendor_id: VendorId::new(4937),
            product_id: ProductId::new(1),
            commissioning_flow: CommissioningFlow::Standard,
            rendezvous: RendezvousFlags::ON_NETWORK,
            discriminator: disc,
            passcode,
            extensions: Vec::new(),
        });

        // 1. Hub returns a matching node -> local discovery is NEVER called.
        let hub_body = json!({
            "nodes": [{
                "instance": "AABB._matterc._udp.local",
                "host": "thermo.local",
                "addresses": ["fe80::5", "fd12::42", "192.168.1.40", "8.8.8.8"],
                "port": 5540,
                "discriminator": 3840,
                "vendor_id": 4937,
                "product_id": 1,
                "commissioning_mode": 2,
                "device_name": "Living Room Valve"
            }],
            "warnings": []
        })
        .to_string();
        let (url, req_rx) = spawn_http_once("200 OK", hub_body).await;
        let hub = test_hub(&url);
        let mut local_called = false;
        let targets = resolve_commission_targets_with_local_fallback(
            &hub,
            &qr_payload,
            None,
            || {
                local_called = true;
                async { Ok(Vec::new()) }
            },
        )
        .await
        .unwrap();
        assert!(!local_called, "hub discovery succeeded so local fallback must not run");
        let req_line = req_rx.await.unwrap();
        assert!(
            req_line.starts_with("GET /v1/admin/matter/discover?discriminator=3840 "),
            "unexpected request line: {req_line}"
        );
        // Public 8.8.8.8 dropped; ULA first, private IPv4 second, link-local last.
        assert_eq!(
            targets,
            vec![
                "[fd12::42]:5540".parse::<SocketAddr>().unwrap(),
                "192.168.1.40:5540".parse::<SocketAddr>().unwrap(),
                "[fe80::5]:5540".parse::<SocketAddr>().unwrap(),
            ]
        );

        // 2. Hub returns 0 nodes + warnings -> warnings are surfaced clearly.
        let warn_body = json!({
            "nodes": [],
            "warnings": ["en0: Local Network multicast blocked (os error 65)"]
        })
        .to_string();
        let (warn_url, _warn_rx) = spawn_http_once("200 OK", warn_body).await;
        let warn_hub = test_hub(&warn_url);
        let warn_err = resolve_commission_targets_with_local_fallback(
            &warn_hub,
            &qr_payload,
            None,
            || async { panic!("local fallback must not run when hub answered 200") },
        )
        .await
        .unwrap_err();
        assert_eq!(warn_err.code, "matter_discovery_failed");
        assert!(
            warn_err.message.contains("Local Network multicast blocked"),
            "expected hub warning in error: {}",
            warn_err.message
        );
        assert!(!warn_err.message.contains('\u{2014}'));
        assert!(!warn_err.message.contains('\u{00b7}'));

        // 3. Older hub returns 404 -> falls back cleanly to local discovery.
        let not_found_body = json!({
            "error": { "code": "not_found", "message": "route not found" }
        })
        .to_string();
        let (old_url, _old_rx) = spawn_http_once("404 Not Found", not_found_body).await;
        let old_hub = test_hub(&old_url);
        let mut fallback_ran = false;
        let fallback_targets = resolve_commission_targets_with_local_fallback(
            &old_hub,
            &qr_payload,
            None,
            || {
                fallback_ran = true;
                async {
                    let mut acc = MdnsAccumulator::new();
                    acc.feed_packet(&build_matterc_response_packet(
                        "LOCAL-1",
                        "local-dev.local",
                        5542,
                        &["D=3840", "CM=1"],
                        &["192.168.1.99".parse().unwrap()],
                    ));
                    Ok(acc.commissionable_nodes())
                }
            },
        )
        .await
        .unwrap();
        assert!(fallback_ran, "404 from older hub must trigger local discovery fallback");
        assert_eq!(
            fallback_targets,
            vec!["192.168.1.99:5542".parse::<SocketAddr>().unwrap()]
        );

        // 4. Manual pairing code omits ?discriminator= (only 4-bit short discriminator is known)
        //    and matches the 12-bit discriminator returned by the hub.
        let manual_payload = OnboardingPayload::Manual(ManualPairingCode {
            discriminator: disc.short(),
            passcode,
            vendor_product: None,
        });
        let manual_hub_body = json!({
            "nodes": [{
                "instance": "MAN1._matterc._udp.local",
                "host": "plug.local",
                "addresses": ["192.168.1.77"],
                "port": 5540,
                "discriminator": 3840,
                "vendor_id": null,
                "product_id": null,
                "commissioning_mode": 1,
                "device_name": null
            }],
            "warnings": []
        })
        .to_string();
        let (manual_url, manual_rx) = spawn_http_once("200 OK", manual_hub_body).await;
        let manual_hub = test_hub(&manual_url);
        let manual_targets = resolve_commission_targets_with_local_fallback(
            &manual_hub,
            &manual_payload,
            None,
            || async { panic!("local fallback must not run when hub returned matching node") },
        )
        .await
        .unwrap();
        let manual_req = manual_rx.await.unwrap();
        assert!(
            manual_req.starts_with("GET /v1/admin/matter/discover "),
            "manual code must omit 12-bit discriminator query param, got: {manual_req}"
        );
        assert_eq!(
            manual_targets,
            vec!["192.168.1.77:5540".parse::<SocketAddr>().unwrap()]
        );

        // 5. 501 Not Implemented from hub also falls back cleanly to local discovery.
        let not_impl_body = json!({
            "error": { "code": "not_available", "message": "not implemented" }
        })
        .to_string();
        let (ni_url, _ni_rx) = spawn_http_once("501 Not Implemented", not_impl_body).await;
        let ni_hub = test_hub(&ni_url);
        let mut ni_fallback = false;
        let ni_targets = resolve_commission_targets_with_local_fallback(
            &ni_hub,
            &qr_payload,
            None,
            || {
                ni_fallback = true;
                async {
                    let mut acc = MdnsAccumulator::new();
                    acc.feed_packet(&build_matterc_response_packet(
                        "LOCAL-2",
                        "local-dev2.local",
                        5543,
                        &["D=3840", "CM=1"],
                        &["192.168.1.100".parse().unwrap()],
                    ));
                    Ok(acc.commissionable_nodes())
                }
            },
        )
        .await
        .unwrap();
        assert!(ni_fallback);
        assert_eq!(
            ni_targets,
            vec!["192.168.1.100:5543".parse::<SocketAddr>().unwrap()]
        );
    }
}
