//! Render the hub's actual plan and refusals without evaluating policy again.
use serde::Serialize;
use serde_json::{json, Value};
use wrath_core::safety::{ActuationPlan, PolicyRefusal};
use wrath_protocol::{Device, SubmitRequestBody};

use super::{rejection_message, rejection_status, tool_error, tool_ok};

#[derive(Serialize)]
#[serde(rename_all = "snake_case")]
pub enum ActionOutcome {
    Applied,
    DryRunPreview,
    Partial,
    ApprovalRequired,
    BlockedByOverride,
    Refused,
    InFlight,
}

#[derive(Serialize)]
#[serde(tag = "state", rename_all = "snake_case")]
pub enum Settlement<'a> {
    Confirmed,
    InFlightSlowChange { idempotency_key: &'a str },
}

pub(super) fn undo(change: Option<wrath_core::safety::ChangeReceipt>) -> Option<Value> {
    match change {
        Some(wrath_core::safety::ChangeReceipt::Confirmed { undo_token, expires_at_ms }) =>
            Some(json!({"undo_token":undo_token,"expires_at_ms":expires_at_ms})),
        _ => None,
    }
}

pub(super) fn preview(
    plan: &ActuationPlan,
    request: &SubmitRequestBody,
    device: &Device,
    action: &wrath_client::home::control::Action,
    doing: &str,
) -> Value {
    let target = json!({"id":device.id,"name":device.name,"room":device.room});
    match plan.admit(false) {
        Err(reason) => refusal(
            reason,
            plan,
            target,
            doing,
            action.input_clamp(request.schema.as_str(), &plan.clamps),
        ),
        Ok(admission) => {
            let mut result = json!({
                "status":"preview", "outcome":ActionOutcome::DryRunPreview,
                "would_apply":[], "excluded":[], "gate":plan.gate,"rate_budget_remaining":plan.rate_remaining,
            });
            if admission == wrath_core::safety::Admission::AwaitApproval {
                result["excluded"] = json!([{"target":target,"reason":"approval_required"}]);
            } else {
                result["would_apply"] =
                    json!([{"target":target,"schema":request.schema,"payload":request.payload}]);
            }
            tool_ok(&result)
        }
    }
}

pub(super) fn refusal(
    reason: PolicyRefusal,
    plan: &ActuationPlan,
    target: Value,
    doing: &str,
    limit: Option<wrath_protocol::safety::ValueClamp>,
) -> Value {
    use PolicyRefusal::*;
    let mut body = json!(reason);
    let rejection = reason.rejection();
    body["target"] = target;
    body["outcome"] = json!(if reason == BlockedByOverride {
        ActionOutcome::BlockedByOverride
    } else {
        ActionOutcome::Refused
    });
    body["status"] = json!(rejection_status(&rejection));
    body["code"] = body["reason"].clone();
    body["message"] = json!(rejection_message(&rejection, doing));
    body["next_action"] = json!({"hint":"Do not repeat this change."});
    match reason {
        BlockedByOverride => {
            body["lease"] = json!(plan.active_override);
            body["message"] = json!(format!(
                "{doing} was blocked by a physical control. Leave the device as it is."
            ));
            tool_ok(&body)
        }
        ProtectedLoadRequiresApproval => {
            body["message"] = json!(format!("{doing} requires separate owner approval."));
            body["next_action"] = json!({"tool":"request_approval","hint":"Ask the owner to review this protected load."});
            tool_ok(&body)
        }
        ValueOutOfRange => {
            body["message"] = json!("This value is outside the device's allowed range.");
            if let Some(limit) = limit {
                body["clamps"] = json!([limit]);
            }
            body["next_action"] = json!({"tool":"get_device","hint":"Check the allowed range."});
            tool_error(&body)
        }
        RateLimited { .. } => {
            body["next_action"] = json!({"hint":"Wait for the rate limit to reset."});
            tool_error(&body)
        }
        _ => tool_error(&body),
    }
}
