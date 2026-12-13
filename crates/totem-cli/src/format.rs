//! Output formatters for human-readable and `--json` CLI modes.
//!
//! All server-supplied strings rendered in human-readable mode pass through
//! [`sanitize_terminal`] to strip ANSI escape sequences and control characters.

use std::io::Write;

use chrono::{DateTime, Utc};
use totem_protocol::{
    ApprovalDecisionResponse, BusAction, CorrelationId, EmitEventResponse, EventFrame, EventKind,
    GrantEffect, GrantTarget, GrantsResponse, HealthResponse, PathsResponse, RejectionReason,
    RequestResponse, SafetyClass, SchemaPattern, SchemasResponse, StreamControl,
};
use uuid::Uuid;

/// Strips ANSI escape sequences (CSI, OSC, 2-byte ESC) and C0/C1 control characters
/// from untrusted/server-supplied strings before printing to a human terminal.
pub fn sanitize_terminal(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    let mut chars = input.chars().peekable();

    while let Some(c) = chars.next() {
        match c {
            // ESC: consume CSI (`ESC [ ... final`), OSC (`ESC ] ... BEL/ST`), or 2-byte sequence.
            '\x1b' => match chars.peek().copied() {
                Some('[') => {
                    chars.next();
                    for next in chars.by_ref() {
                        if ('@'..='~').contains(&next) {
                            break;
                        }
                    }
                }
                Some(']') => {
                    chars.next();
                    while let Some(next) = chars.next() {
                        if next == '\x07' {
                            break;
                        }
                        if next == '\x1b' && chars.peek() == Some(&'\\') {
                            chars.next();
                            break;
                        }
                    }
                }
                Some(_) => {
                    chars.next();
                }
                None => {}
            },
            // Single-byte C1 CSI (U+009B): consume parameter + final byte.
            '\u{009B}' => {
                for next in chars.by_ref() {
                    if ('@'..='~').contains(&next) {
                        break;
                    }
                }
            }
            // Replace whitespace control characters with a single space.
            '\n' | '\r' | '\t' => out.push(' '),
            // Drop all remaining C0 (0x00..=0x1F) and C1 (0x7F..=0x9F) control characters.
            ch if ch.is_control() => {}
            ch => out.push(ch),
        }
    }

    out
}

pub fn write_json<W: Write, T: serde::Serialize>(
    out: &mut W,
    value: &T,
) -> Result<(), std::io::Error> {
    let text = serde_json::to_string_pretty(value)
        .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidData, e))?;
    writeln!(out, "{text}")
}

pub fn write_ndjson<W: Write, T: serde::Serialize>(
    out: &mut W,
    value: &T,
) -> Result<(), std::io::Error> {
    let text = serde_json::to_string(value)
        .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidData, e))?;
    writeln!(out, "{text}")?;
    out.flush()
}

pub fn write_health<W: Write>(
    out: &mut W,
    resp: &HealthResponse,
    json: bool,
) -> Result<(), std::io::Error> {
    if json {
        return write_json(out, resp);
    }
    writeln!(out, "status:           {}", sanitize_terminal(&resp.status))?;
    writeln!(
        out,
        "bus_id:           {}",
        sanitize_terminal(resp.bus_id.as_str())
    )?;
    writeln!(out, "adapters_running: {}", resp.adapters_running)
}

pub fn write_paths<W: Write>(
    out: &mut W,
    resp: &PathsResponse,
    json: bool,
) -> Result<(), std::io::Error> {
    if json {
        return write_json(out, resp);
    }
    if resp.paths.is_empty() {
        return writeln!(out, "(no visible paths)");
    }
    for rec in &resp.paths {
        let emits = rec
            .schemas_emitted
            .iter()
            .map(|s| sanitize_terminal(s.as_str()))
            .collect::<Vec<_>>()
            .join(", ");
        let accepts = rec
            .schemas_accepted
            .iter()
            .map(|s| sanitize_terminal(s.as_str()))
            .collect::<Vec<_>>()
            .join(", ");
        writeln!(
            out,
            "{}  [{}]",
            sanitize_terminal(rec.primary_path.as_str()),
            rec.thing_id
        )?;
        if !rec.aliases.is_empty() {
            let aliases = rec
                .aliases
                .iter()
                .map(|p| sanitize_terminal(p.as_str()))
                .collect::<Vec<_>>()
                .join(", ");
            writeln!(out, "  aliases: {aliases}")?;
        }
        if !emits.is_empty() {
            writeln!(out, "  emits:   {emits}")?;
        }
        if !accepts.is_empty() {
            writeln!(out, "  accepts: {accepts}")?;
        }
    }
    Ok(())
}

pub fn write_schemas<W: Write>(
    out: &mut W,
    resp: &SchemasResponse,
    json: bool,
) -> Result<(), std::io::Error> {
    if json {
        return write_json(out, resp);
    }
    if resp.schemas.is_empty() {
        return writeln!(out, "(no visible schemas)");
    }
    for schema in &resp.schemas {
        let mut flags = Vec::new();
        if schema.retained {
            flags.push("retained");
        }
        if schema.ephemeral {
            flags.push("ephemeral");
        }
        if schema.safety == SafetyClass::Critical {
            flags.push("critical");
        }
        let flag_str = if flags.is_empty() {
            String::new()
        } else {
            format!(" [{}]", flags.join(", "))
        };
        let name = sanitize_terminal(schema.name.as_str());
        if schema.description.is_empty() {
            writeln!(out, "{name}{flag_str}")?;
        } else {
            writeln!(
                out,
                "{name}{flag_str} - {}",
                sanitize_terminal(&schema.description)
            )?;
        }
    }
    Ok(())
}

pub fn write_grants<W: Write>(
    out: &mut W,
    resp: &GrantsResponse,
    json: bool,
) -> Result<(), std::io::Error> {
    if json {
        return write_json(out, resp);
    }
    writeln!(
        out,
        "principal:   {}",
        sanitize_terminal(resp.principal.as_str())
    )?;
    writeln!(out, "grant_epoch: {}", resp.grant_epoch)?;
    if resp.grants.is_empty() {
        return writeln!(out, "(no active grants)");
    }
    for grant in &resp.grants {
        let effect = match grant.effect {
            GrantEffect::Allow => "allow",
            GrantEffect::Ask => "ask",
            GrantEffect::Deny => "deny",
        };
        let action = match grant.action {
            BusAction::Emit => "emit",
            BusAction::Receive => "receive",
            BusAction::Request => "request",
            BusAction::Spawn => "spawn",
            BusAction::Mount => "mount",
            BusAction::Approve => "approve",
            BusAction::RegisterSchema => "register_schema",
        };
        let target = match &grant.target {
            GrantTarget::Thing(id) => format!("thing:{id}"),
            GrantTarget::ExactPath(p) => format!("exact:{}", sanitize_terminal(p.as_str())),
            GrantTarget::PathGlob(g) => format!("glob:{}", sanitize_terminal(g.as_str())),
        };
        let schema = match &grant.schema {
            SchemaPattern::Any => "*".to_string(),
            SchemaPattern::Family(f) => sanitize_terminal(f),
            SchemaPattern::Exact(s) => sanitize_terminal(s.as_str()),
        };
        writeln!(
            out,
            "  {}  {effect:<5}  {action:<15}  {target}  schema={schema}",
            grant.id
        )?;
    }
    Ok(())
}

pub fn write_emit_response<W: Write>(
    out: &mut W,
    resp: &EmitEventResponse,
    json: bool,
) -> Result<(), std::io::Error> {
    if json {
        return write_json(out, resp);
    }
    writeln!(out, "event_id: {}", resp.event_id)
}

pub fn write_request_response<W: Write>(
    out: &mut W,
    resp: &RequestResponse,
    json: bool,
) -> Result<(), std::io::Error> {
    if json {
        return write_json(out, resp);
    }
    writeln!(out, "correlation_id: {}", resp.correlation_id)?;
    let payload_str = sanitize_terminal(&resp.outcome.payload.to_string());
    match &resp.outcome.kind {
        EventKind::Response { .. } => {
            writeln!(out, "status:         response")?;
            writeln!(
                out,
                "schema:         {}",
                sanitize_terminal(resp.outcome.schema.as_str())
            )?;
            writeln!(out, "payload:        {payload_str}")?;
        }
        EventKind::Rejection { reason, .. } => {
            writeln!(out, "status:         rejected ({})", format_rejection(reason))?;
            writeln!(out, "payload:        {payload_str}")?;
        }
        other => {
            writeln!(out, "status:         {other:?}")?;
            writeln!(out, "payload:        {payload_str}")?;
        }
    }
    Ok(())
}

/// Prints the approval details clearly before requesting interactive confirmation.
pub fn write_approval_review<W: Write>(
    out: &mut W,
    approval_id: Uuid,
    correlation_id: CorrelationId,
    payload_hash: &str,
    expires_at: DateTime<Utc>,
    approved: bool,
    reason: Option<&str>,
) -> Result<(), std::io::Error> {
    let action = if approved { "APPROVE" } else { "DENY" };
    writeln!(out, "Pending Ask review ({action}):")?;
    writeln!(out, "  approval_id:    {approval_id}")?;
    writeln!(out, "  correlation_id: {correlation_id}")?;
    writeln!(out, "  payload_hash:   {}", sanitize_terminal(payload_hash))?;
    writeln!(out, "  expires_at:     {}", expires_at.to_rfc3339())?;
    if let Some(r) = reason {
        writeln!(out, "  reason:         {}", sanitize_terminal(r))?;
    }
    out.flush()
}

pub fn write_approval_response<W: Write>(
    out: &mut W,
    resp: &ApprovalDecisionResponse,
    json: bool,
) -> Result<(), std::io::Error> {
    if json {
        return write_json(out, resp);
    }
    let decision = if resp.approved { "approved" } else { "denied" };
    writeln!(out, "approval_id: {}", resp.approval_id)?;
    writeln!(out, "decision:    {decision}")?;
    writeln!(out, "event_id:    {}", resp.event_id)
}

pub fn write_stream_event<W: Write>(
    out: &mut W,
    frame: &EventFrame,
    json: bool,
) -> Result<(), std::io::Error> {
    if json {
        return write_ndjson(out, frame);
    }
    writeln!(
        out,
        "{}  {}  {}  {}",
        frame.event.timestamp.to_rfc3339(),
        sanitize_terminal(frame.event.path.as_str()),
        sanitize_terminal(frame.event.schema.as_str()),
        sanitize_terminal(&frame.event.payload.to_string())
    )?;
    out.flush()
}

pub fn write_stream_control<W: Write, E: Write>(
    out: &mut W,
    err: &mut E,
    ctrl: &StreamControl,
    json: bool,
) -> Result<(), std::io::Error> {
    if json {
        return write_ndjson(err, ctrl);
    }
    match ctrl {
        StreamControl::Connected {
            principal,
            grant_epoch,
        } => writeln!(
            out,
            "[control] connected principal={} grant_epoch={grant_epoch}",
            sanitize_terminal(principal.as_str())
        )?,
        StreamControl::Heartbeat { timestamp } => {
            writeln!(out, "[control] heartbeat {}", timestamp.to_rfc3339())?
        }
        StreamControl::Revoked { reason } => {
            writeln!(err, "[control] revoked: {}", sanitize_terminal(reason))?
        }
        StreamControl::DevicePolicyChanged { .. } => writeln!(err, "[control] device policy changed")?,
        StreamControl::Lagged { dropped } => writeln!(err, "[control] lagged: dropped={dropped}")?,
    }
    out.flush()?;
    err.flush()
}

fn format_rejection(reason: &RejectionReason) -> String {
    match reason {
        RejectionReason::NoRoute => "no_route".to_string(),
        RejectionReason::Denied { detail } => format!("denied: {}", sanitize_terminal(detail)),
        RejectionReason::Timeout => "timeout".to_string(),
        RejectionReason::LoopDetected { detail } => {
            format!("loop_detected: {}", sanitize_terminal(detail))
        }
        RejectionReason::RateLimited { retry_after_ms } => {
            format!("rate_limited: retry_after_ms={retry_after_ms}")
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sanitize_terminal_strips_csi_osc_c0_and_c1_escapes() {
        let malicious = "\x1b[31mRED\x1b[0m \x1b]0;pwned-title\x07ok\u{009B}2J\x08\r\nnext";
        let cleaned = sanitize_terminal(malicious);
        assert_eq!(cleaned, "RED ok  next");
        assert!(!cleaned.contains('\x1b'));
        assert!(!cleaned.contains('\x07'));
        assert!(!cleaned.contains('\u{009B}'));
    }
}
