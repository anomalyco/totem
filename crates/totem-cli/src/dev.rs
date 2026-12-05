//! `totem dev`: the raw API for developers, unchanged from the earlier top-level commands.

use std::io::{BufRead, Write};

use totem_client::{clamp_deadline_ms, SseMessage, TotemClient};
use totem_protocol::{
    ApprovalDecisionRequest, CorrelationId, EmitEventRequest, EventId, EventStreamQuery, Path,
    SchemaName, StreamControl, SubmitRequestBody,
};

use totem_protocol::answer::{Refusal, RefusalWords};
use totem_protocol::{EventKind, RejectionReason, RequestResponse};

use crate::adapter::{self, AdapterOutcome};
use crate::problem::{Exit, Problem};
use crate::cli::DevCommand;
use crate::format;
use crate::CliError;

/// Runs one `totem dev` command. `client` is only built for commands that talk to the hub.
pub async fn run<R: BufRead, W: Write, E: Write>(
    command: DevCommand,
    client: impl FnOnce() -> Result<TotemClient, CliError>,
    json: bool,
    input: &mut R,
    out: &mut W,
    err: &mut E,
) -> Result<(), CliError> {
    // `totem dev adapter` is strictly offline: it never needs a hub address or token.
    if let DevCommand::Adapter(args) = &command {
        let outcome = adapter::run(&args.command, json, out)?;
        return match outcome {
            AdapterOutcome::Success => Ok(()),
            other => Err(CliError::AdapterExit {
                code: other.exit_code(),
                message: other.message().to_string(),
            }),
        };
    }

    let client = client()?;

    match command {
        DevCommand::Health => {
            let resp = client.health().await?;
            format::write_health(out, &resp, json)?;
        }
        DevCommand::Openapi => {
            let spec = client.openapi().await?;
            format::write_json(out, &spec)?;
        }
        DevCommand::Paths => {
            let resp = client.list_paths().await?;
            format::write_paths(out, &resp, json)?;
        }
        DevCommand::Schemas => {
            let resp = client.list_schemas().await?;
            format::write_schemas(out, &resp, json)?;
        }
        DevCommand::Grants => {
            let resp = client.list_grants().await?;
            format::write_grants(out, &resp, json)?;
        }
        DevCommand::Watch(args) => {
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
        DevCommand::Emit(args) => {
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
        DevCommand::Request(args) => {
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
            if let Some(problem) = refusal(&resp) {
                return Err(CliError::Refused(problem));
            }
        }
        DevCommand::Approve(args) => {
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
        DevCommand::Adapter(_) => {
            return Err(CliError::InvalidArg(
                "adapter commands never contact a Totem hub".to_string(),
            ));
        }
    }

    Ok(())
}

/// The problem a request's answer stands for, when the hub or the device did not do it.
fn refusal(resp: &RequestResponse) -> Option<Problem> {
    let path = resp.outcome.path.as_str();
    match &resp.outcome.kind {
        EventKind::Rejection { reason, .. } => Some(match reason {
            RejectionReason::Denied { .. } => Problem::new(
                Exit::NotAllowed,
                "not_allowed",
                "This access token is not allowed to make that request, or no one approved it. \
                 Ask the hub's owner for access.",
            ),
            RejectionReason::Timeout => Problem::failed(
                "device_timeout",
                format!("{path} didn't answer in time, so nothing changed."),
            ),
            RejectionReason::NoRoute => Problem::failed(
                "not_connected",
                format!("Nothing is handling {path} right now; its integration may have stopped. Run `totem status`."),
            ),
            RejectionReason::RateLimited { retry_after_ms } => Problem::failed(
                "too_many_changes",
                format!("Too many requests to {path} at once. Try again in {} s.", retry_after_ms.div_ceil(1000).max(1)),
            ),
            RejectionReason::LoopDetected { .. } => Problem::failed(
                "loop_stopped",
                format!("The hub stopped this request to {path} because it would repeat itself."),
            ),
        }),
        EventKind::Response { .. } => Refusal::of(&resp.outcome.payload).map(|r| {
            // A developer sees the integration's own reason too: it is what to fix.
            let message = match integration_reason(&resp.outcome.payload) {
                Some(reason) => format!("{} The integration said: {reason}.", r.message(path)),
                None => r.message(path),
            };
            Problem::failed(r.code(), message)
        }),
        _ => None,
    }
}

/// The reason an integration gave for refusing, without the wrapper it was sent in
/// (`handler error (unknown_option): ...`), on one line and kept short.
fn integration_reason(payload: &serde_json::Value) -> Option<String> {
    let raw = payload.get("message").and_then(serde_json::Value::as_str)?;
    let reason = match raw.split_once("): ") {
        Some((head, rest)) if head.starts_with("handler error (") => rest,
        _ => raw,
    };
    let reason: String = reason
        .chars()
        .filter(|c| !c.is_control())
        .take(200)
        .collect::<String>()
        .trim()
        .trim_end_matches('.')
        .to_owned();
    Some(crate::format::sanitize_terminal(&reason)).filter(|r| !r.is_empty())
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;
    use totem_protocol::{CorrelationId, Event, Origin, Path, PrincipalId, SchemaName, ThingId};

    fn answered(payload: serde_json::Value) -> RequestResponse {
        let request = Event::request(
            ThingId::mint(),
            Path::new("/helpers/house-mode").unwrap(),
            SchemaName::parse("helper.select.request@1").unwrap(),
            json!({}),
            1_000,
            PrincipalId::root(),
            Origin::Human,
        );
        let outcome = Event::response_to(
            &request,
            SchemaName::parse("adapter.error@1").unwrap(),
            payload,
            PrincipalId::root(),
            Origin::Adapter,
        );
        RequestResponse { correlation_id: CorrelationId::mint(), outcome }
    }

    #[test]
    fn a_refused_developer_request_says_the_integrations_own_reason() {
        let problem = refusal(&answered(json!({
            "ok": false,
            "code": "unknown_option",
            "message": "handler error (unknown_option): option 'holiday' is not one of the allowed options"
        })))
        .expect("a refusal");
        assert!(
            problem.message.ends_with("The integration said: option 'holiday' is not one of the allowed options."),
            "{}",
            problem.message
        );
        assert!(!problem.message.contains("handler error"), "{}", problem.message);
    }
}
