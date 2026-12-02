//! `totem-cli`: Clean-room CLI client for Totem talking strictly to `totem-server`
//! over the public `totem-protocol` HTTP and SSE API.

pub mod adapter;
pub mod cli;
pub mod format;

use std::io::{BufRead, Write};

use thiserror::Error;
use totem_protocol::{
    ApprovalDecisionRequest, CorrelationId, EmitEventRequest, EventId, EventStreamQuery, Path,
    SchemaName, StreamControl, SubmitRequestBody,
};

use crate::adapter::{AdapterError, AdapterOutcome};
use crate::cli::{Cli, Command};
use totem_client::{clamp_deadline_ms, ClientError, SseMessage, TotemClient};

/// Top-level CLI execution errors.
#[derive(Debug, Error)]
pub enum CliError {
    #[error("invalid argument: {0}")]
    InvalidArg(String),

    #[error("operation cancelled by operator")]
    Cancelled,

    #[error(transparent)]
    Client(#[from] ClientError),

    #[error(transparent)]
    Adapter(#[from] AdapterError),

    /// An `totem adapter` gate rejected the input with a specific process exit code.
    #[error("{message}")]
    AdapterExit {
        /// Process exit code (`2` escalation, `3` revoked).
        code: u8,
        /// Operator-readable explanation.
        message: String,
    },

    #[error("output I/O error: {0}")]
    Io(#[from] std::io::Error),
}

/// Executes a parsed [`Cli`] command using an injectable input reader for interactive prompts.
pub async fn run_cli<R: BufRead, W: Write, E: Write>(
    cli: Cli,
    input: &mut R,
    out: &mut W,
    err: &mut E,
) -> Result<(), CliError> {
    let json = cli.json;

    // `totem adapter` is strictly offline: it must never require a server URL or token.
    if let Command::Adapter(args) = &cli.command {
        let outcome = adapter::run(&args.command, json, out)?;
        return match outcome {
            AdapterOutcome::Success => Ok(()),
            other => Err(CliError::AdapterExit {
                code: other.exit_code(),
                message: other.message().to_string(),
            }),
        };
    }

    let client = TotemClient::new(&cli.url, cli.token)?;

    match cli.command {
        Command::Health => {
            let resp = client.health().await?;
            format::write_health(out, &resp, json)?;
        }
        Command::Openapi => {
            let spec = client.openapi().await?;
            format::write_json(out, &spec)?;
        }
        Command::Paths => {
            let resp = client.list_paths().await?;
            format::write_paths(out, &resp, json)?;
        }
        Command::Schemas => {
            let resp = client.list_schemas().await?;
            format::write_schemas(out, &resp, json)?;
        }
        Command::Grants => {
            let resp = client.list_grants().await?;
            format::write_grants(out, &resp, json)?;
        }
        Command::Watch(args) => {
            let query = EventStreamQuery {
                path_glob: Some(args.pattern),
                schema: Some(args.schema),
                delivery: args.delivery,
                capacity: None,
                include_retained: Some(!args.no_retained),
            };
            let mut stream = client.watch_events(&query).await?;
            let mut seen_events = 0usize;

            while let Some(item) = stream.next_message().await {
                match item? {
                    SseMessage::Control(ctrl) => {
                        let is_revoked = matches!(ctrl, StreamControl::Revoked { .. });
                        format::write_stream_control(out, err, &ctrl, json)?;
                        if is_revoked {
                            break;
                        }
                    }
                    SseMessage::Event(frame) => {
                        format::write_stream_event(out, &frame, json)?;
                        seen_events += 1;
                        if let Some(limit) = args.limit {
                            if seen_events >= limit {
                                break;
                            }
                        }
                    }
                }
            }
        }
        Command::Emit(args) => {
            let path = Path::new(&args.path).map_err(|e| CliError::InvalidArg(e.to_string()))?;
            let schema =
                SchemaName::parse(&args.schema).map_err(|e| CliError::InvalidArg(e.to_string()))?;
            let payload: serde_json::Value = serde_json::from_str(&args.payload)
                .map_err(|e| CliError::InvalidArg(format!("invalid JSON payload: {e}")))?;

            let body = EmitEventRequest {
                path,
                schema,
                payload,
                caused_by: args.caused_by.map(EventId),
                idempotency_key: args.idempotency_key,
            };
            let resp = client.emit_event(&body).await?;
            format::write_emit_response(out, &resp, json)?;
        }
        Command::Request(args) => {
            let path = Path::new(&args.path).map_err(|e| CliError::InvalidArg(e.to_string()))?;
            let schema =
                SchemaName::parse(&args.schema).map_err(|e| CliError::InvalidArg(e.to_string()))?;
            let payload: serde_json::Value = serde_json::from_str(&args.payload)
                .map_err(|e| CliError::InvalidArg(format!("invalid JSON payload: {e}")))?;

            let body = SubmitRequestBody {
                path,
                schema,
                payload,
                deadline_ms: clamp_deadline_ms(args.timeout_ms),
                caused_by: args.caused_by.map(EventId),
            };
            let resp = client.send_request(&body).await?;
            format::write_request_response(out, &resp, json)?;
        }
        Command::Approve(args) => {
            let expires_at = args.expires_at;
            let correlation_id = CorrelationId(args.correlation_id);
            let approved = !args.deny;

            // Always show clear approval details to stderr before submitting/confirming
            // (writing to stderr preserves pure JSON on stdout when `--json` is used).
            format::write_approval_review(
                err,
                args.approval_id,
                correlation_id,
                &args.payload_hash,
                expires_at,
                approved,
                args.reason.as_deref(),
            )?;

            if !args.yes {
                let verb = if approved { "approval" } else { "denial" };
                write!(err, "Confirm {verb}? [y/N]: ")?;
                err.flush()?;

                let mut answer = String::new();
                input.read_line(&mut answer)?;
                let trimmed = answer.trim();
                if !trimmed.eq_ignore_ascii_case("y") && !trimmed.eq_ignore_ascii_case("yes") {
                    return Err(CliError::Cancelled);
                }
            }

            let body = ApprovalDecisionRequest {
                correlation_id,
                payload_hash: args.payload_hash,
                expires_at,
                approved,
                reason: args.reason,
            };
            let resp = client.approve(args.approval_id, &body).await?;
            format::write_approval_response(out, &resp, json)?;
        }
        // Handled above, before any server client exists. Kept as an explicit arm so the
        // match stays exhaustive without a panic path.
        Command::Adapter(_) => {
            return Err(CliError::InvalidArg(
                "adapter commands never contact a Totem server".to_string(),
            ));
        }
    }

    Ok(())
}
