//! Safety policy for voice actuation: one pure function that decides whether a spoken
//! intent may actuate a target, may only be submitted for human approval, or must be
//! refused outright.
//!
//! # Why it exists
//!
//! A voice satellite is the least trustworthy input Totem has. It hears whatever is said
//! in a room, it cannot prove who is speaking, and its transcript is text an attacker may
//! have chosen. This module is the place where that fact is turned into a decision, before
//! any request event is emitted.
//!
//! # The invariants it implements
//!
//! Everything below is [research/PRIMITIVES.md](../../../research/PRIMITIVES.md):
//!
//! - **Invariant 9 (provenance).** A voice satellite is registered as
//!   `PrincipalKind::ExternalUntrusted`, because "a shared tablet or an unrecognised voice
//!   is not" an authenticated person. Every event it causes is therefore stamped
//!   `external_untrusted` by the bus, and that taint is inherited along `caused_by` and
//!   cannot be laundered: nothing downstream can clear it by re-emitting the event, and
//!   physical-safety grants may refuse tainted requests.
//! - **Invariant 9 again (LLM).** An LLM-proposed action is `llm_derived`, and taint also
//!   follows the agent session, so a prompt-injected transcript that reaches the agent
//!   fallback stays tainted however it is re-emitted. [`effective_speaker`] therefore
//!   treats every `llm_derived` action as unverified: an LLM can never vouch for a speaker.
//! - **Invariant 13 (grants resolve at check time).** `totem-core` downgrades a non-`ThingId`
//!   pinned `Allow` grant to `Ask` when the schema is registry-`Critical` **and** the Thing was
//!   mounted after the grant was created. That is narrower than it sounds: an operator-declared
//!   Critical target whose request schema is registered `Standard`, or a lock that was mounted
//!   before the voice adapter, is **not** covered by it. This module is therefore not the only
//!   control, and [`crate::intent`] does not rely on that downgrade at all: it declares an
//!   explicit `Ask` grant for every target it is configured to treat as Critical and refuses to
//!   submit a Critical request unless it has first proven, from its own grants, that the bus
//!   decision will be `Ask`.
//! - **Invariant 8 (grants are allow, deny or ask).** [`CriticalVoicePolicy::Ask`] does not
//!   mean "ask the speaker" or "ask the model". It means the request is submitted so the
//!   bus suspends it until a **human** principal other than the requester approves it: an
//!   approval from an LLM or from a tainted session is refused, and an unanswered `ask`
//!   expires and denies.
//!
//! # Decision order
//!
//! [`evaluate`] is total and pure: the same [`GuardInput`] and policy always give the same
//! [`GuardDecision`], with no clock, no I/O and no interior mutability.
//!
//! 1. Not an actuation (a state query) -> [`GuardDecision::Allow`].
//! 2. [`SafetyClass::Standard`] target -> [`GuardDecision::Allow`].
//! 3. [`SafetyClass::Critical`] target with a verified effective speaker ->
//!    [`GuardDecision::Allow`].
//! 4. Otherwise the speaker is unverified: [`GuardDecision::Blocked`] under
//!    [`CriticalVoicePolicy::Refuse`] (the default) and [`GuardDecision::Ask`] under
//!    [`CriticalVoicePolicy::Ask`].
//!
//! # Hiding state instead of refusing it
//!
//! Rule 1 allows every query, including "is the front door locked?". Reading state is not
//! an actuation, and this function deliberately does not become a privacy filter: it has no
//! notion of which target is being read. [`crate::intent`] layers a stricter local rule on top
//! of it — [`crate::intent::IntentConfig::allow_unverified_queries`] defaults to `false`, so
//! an unverified speaker may not query a Critical target — and an operator who wants to hide
//! state from everyone must deny the `Receive` grant on that path so the bus withholds the
//! answer. Refusing a read inside this pure policy would be a second, weaker rule that an
//! operator could forget to keep in step with their grants.
//!
//! # Invariants this module upholds
//!
//! - **Fail closed.** The default policy is [`CriticalVoicePolicy::Refuse`]: an unverified
//!   speaker never reaches a `Critical` target at all.
//! - **No credentials.** Nothing here holds, logs or formats a secret; the only string a
//!   decision carries is one of the two documented reason constants.
//! - **No panics, no `unsafe`, no blocking calls.** The whole policy is a handful of
//!   comparisons over values already validated upstream.

use serde::{Deserialize, Serialize};
use totem_adapter_sdk::totem_core::SafetyClass;

use crate::schemas::{IntentAction, SpeakerClaim};

/// What to do when an unverified speaker asks for a `Critical` target.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CriticalVoicePolicy {
    /// Refuse in the adapter: an unverified speaker never reaches a `Critical` target at
    /// all, and the satellite is told why. This is the default because it is the one
    /// choice that does not depend on a human answering in time.
    #[default]
    Refuse,
    /// Submit the request so the bus suspends it for human approval (Invariant 8).
    ///
    /// The approval must come from a human principal other than the requester: the bus
    /// refuses an approval from an LLM or from a tainted session, and an unanswered
    /// `ask` expires and denies. This verdict alone is **not** enough to actuate:
    /// [`crate::intent`] proves from its own grants that the bus decision for the target
    /// will really be `Ask` and refuses to submit when it cannot.
    Ask,
}

/// Everything [`evaluate`] needs to decide, already resolved by the caller.
#[derive(Debug, Clone, PartialEq)]
pub struct GuardInput {
    /// Who the satellite believes is speaking, and how far that belief is trusted.
    pub speaker: SpeakerClaim,
    /// Safety class of the target, combined from configuration and the bus registry with
    /// [`stricter_safety`].
    pub target_safety: SafetyClass,
    /// Whether this intent changes something. Use [`is_actuation`] to derive it from the
    /// action rather than trusting a payload flag.
    pub is_actuation: bool,
    /// Whether the action was proposed by an LLM fallback rather than the offline matcher.
    pub llm_derived: bool,
}

/// The outcome of the policy.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum GuardDecision {
    /// Proceed: emit the request.
    Allow,
    /// Proceed so the bus suspends the request for a human approver (Invariant 8).
    ///
    /// The caller must establish that the bus will in fact suspend: see
    /// [`crate::intent`]'s Ask proof.
    Ask,
    /// Do not emit the request. `reason` is one of the documented reason constants.
    Blocked {
        /// Machine-readable reason, [`REASON_UNVERIFIED_CRITICAL`] or
        /// [`REASON_LLM_DERIVED_CRITICAL`].
        reason: String,
    },
}

/// Reason recorded when an unverified human voice asked for a `Critical` target.
pub const REASON_UNVERIFIED_CRITICAL: &str = "critical_target_unverified_speaker";

/// Reason recorded when an LLM-proposed action asked for a `Critical` target.
pub const REASON_LLM_DERIVED_CRITICAL: &str = "critical_target_llm_derived";

/// Spoken reply for a blocked request.
pub const REPLY_BLOCKED: &str = "I can't do that without verifying who you are.";

/// Spoken reply when the request was submitted for human approval.
pub const REPLY_ASK: &str = "I need you to approve that.";

/// Spoken reply when an approval was denied.
pub const REPLY_DENIED: &str = "That was denied.";

/// Spoken reply when the outcome is unknown: the request timed out, found no route, was rate
/// limited, or the owner's answer does not say whether the action happened (Invariant 6).
pub const REPLY_UNKNOWN: &str = "I couldn't confirm that.";

/// Spoken reply when this adapter is too busy to take another utterance.
pub const REPLY_BUSY: &str = "Sorry, I'm busy. Try again in a moment.";

/// Spoken reply when nothing in the utterance could be understood.
pub const REPLY_NO_MATCH: &str = "Sorry, I didn't understand that.";

/// Spoken reply when the requested action completed.
pub const REPLY_DONE: &str = "Done.";

/// Spoken reply when the requested action failed.
pub const REPLY_FAILED: &str = "Sorry, that didn't work.";

/// Spoken reply when this adapter may not read a Critical target's answer because the operator has
/// not approved its read access.
///
/// This is deliberately **not** [`REPLY_DENIED`]: nothing was denied, nothing was submitted, and
/// saying "That was denied." would tell the room an approval had been refused when in fact the
/// operator has to grant this adapter permission to read the target's answers.
pub const REPLY_READ_ACCESS: &str =
    "I need permission to read that answer. Please approve my access to it.";

/// The speaker the policy actually acts on.
///
/// An LLM can never vouch for a speaker, so an `llm_derived` action is always treated as
/// unverified and the claimed principal is dropped entirely: a claim an LLM repeated is
/// not evidence about who is in the room (Invariant 9). Otherwise the claim is returned
/// unchanged.
pub fn effective_speaker(speaker: &SpeakerClaim, llm_derived: bool) -> SpeakerClaim {
    if llm_derived {
        return SpeakerClaim::unverified();
    }
    speaker.clone()
}

/// Returns `true` when `action` changes something rather than reading it.
///
/// A query reads state and is not an actuation, so it never reaches the `Critical` branch
/// of [`evaluate`].
pub fn is_actuation(action: &IntentAction) -> bool {
    match action {
        IntentAction::Switch { .. }
        | IntentAction::Brightness { .. }
        | IntentAction::Cover { .. }
        | IntentAction::Lock { .. } => true,
        IntentAction::Query { .. } => false,
    }
}

/// Combines two safety classes, with `Critical` winning over `Standard`.
///
/// Used to combine a class configured in the adapter with the one the bus registry
/// reports for the target's schema, so a target is only treated as `Standard` when both
/// sources agree it is.
pub fn stricter_safety(a: SafetyClass, b: SafetyClass) -> SafetyClass {
    if a == SafetyClass::Critical || b == SafetyClass::Critical {
        SafetyClass::Critical
    } else {
        SafetyClass::Standard
    }
}

/// The whole policy, as a pure function.
///
/// Rules, in order: a non-actuation is always allowed; a `Standard` target is always
/// allowed; a `Critical` target is allowed only for a verified effective speaker, and
/// otherwise blocked under [`CriticalVoicePolicy::Refuse`] or handed to the bus's human
/// approval under [`CriticalVoicePolicy::Ask`].
pub fn evaluate(input: &GuardInput, policy: CriticalVoicePolicy) -> GuardDecision {
    if !input.is_actuation {
        return GuardDecision::Allow;
    }
    if input.target_safety == SafetyClass::Standard {
        return GuardDecision::Allow;
    }
    let speaker = effective_speaker(&input.speaker, input.llm_derived);
    if speaker.is_verified() {
        return GuardDecision::Allow;
    }
    let reason = if input.llm_derived {
        REASON_LLM_DERIVED_CRITICAL
    } else {
        REASON_UNVERIFIED_CRITICAL
    };
    match policy {
        CriticalVoicePolicy::Refuse => GuardDecision::Blocked {
            reason: reason.to_string(),
        },
        CriticalVoicePolicy::Ask => GuardDecision::Ask,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::schemas::SpeakerTrust;

    fn unverified_speaker() -> SpeakerClaim {
        SpeakerClaim::unverified()
    }

    fn verified_speaker() -> SpeakerClaim {
        SpeakerClaim::verified("/principals/a").expect("valid principal path")
    }

    fn input(
        speaker: SpeakerClaim,
        target_safety: SafetyClass,
        is_actuation: bool,
        llm_derived: bool,
    ) -> GuardInput {
        GuardInput {
            speaker,
            target_safety,
            is_actuation,
            llm_derived,
        }
    }

    #[test]
    fn a_query_is_always_allowed() {
        for policy in [CriticalVoicePolicy::Refuse, CriticalVoicePolicy::Ask] {
            for safety in [SafetyClass::Standard, SafetyClass::Critical] {
                for llm_derived in [false, true] {
                    assert_eq!(
                        evaluate(
                            &input(unverified_speaker(), safety, false, llm_derived),
                            policy
                        ),
                        GuardDecision::Allow
                    );
                }
            }
        }
    }

    #[test]
    fn a_standard_target_is_always_allowed() {
        for policy in [CriticalVoicePolicy::Refuse, CriticalVoicePolicy::Ask] {
            for llm_derived in [false, true] {
                assert_eq!(
                    evaluate(
                        &input(unverified_speaker(), SafetyClass::Standard, true, llm_derived),
                        policy
                    ),
                    GuardDecision::Allow
                );
            }
        }
    }

    #[test]
    fn a_verified_speaker_may_actuate_a_critical_target() {
        for policy in [CriticalVoicePolicy::Refuse, CriticalVoicePolicy::Ask] {
            assert_eq!(
                evaluate(
                    &input(verified_speaker(), SafetyClass::Critical, true, false),
                    policy
                ),
                GuardDecision::Allow
            );
        }
    }

    #[test]
    fn an_unverified_speaker_is_refused_on_a_critical_target() {
        assert_eq!(
            evaluate(
                &input(unverified_speaker(), SafetyClass::Critical, true, false),
                CriticalVoicePolicy::Refuse
            ),
            GuardDecision::Blocked {
                reason: REASON_UNVERIFIED_CRITICAL.to_string()
            }
        );
        assert_eq!(
            evaluate(
                &input(unverified_speaker(), SafetyClass::Critical, true, false),
                CriticalVoicePolicy::Ask
            ),
            GuardDecision::Ask
        );
    }

    #[test]
    fn an_llm_derived_action_is_never_verified() {
        assert_eq!(
            evaluate(
                &input(verified_speaker(), SafetyClass::Critical, true, true),
                CriticalVoicePolicy::Refuse
            ),
            GuardDecision::Blocked {
                reason: REASON_LLM_DERIVED_CRITICAL.to_string()
            }
        );
        assert_eq!(
            evaluate(
                &input(verified_speaker(), SafetyClass::Critical, true, true),
                CriticalVoicePolicy::Ask
            ),
            GuardDecision::Ask
        );
    }

    #[test]
    fn effective_speaker_drops_a_verified_claim_when_llm_derived() {
        let claim = verified_speaker();
        let downgraded = effective_speaker(&claim, true);
        assert!(!downgraded.is_verified());
        assert_eq!(downgraded.trust, SpeakerTrust::Unverified);
        assert_eq!(downgraded.claimed_principal, None);

        let kept = effective_speaker(&claim, false);
        assert!(kept.is_verified());
        assert_eq!(kept, claim);
    }

    #[test]
    fn is_actuation_covers_every_action_variant() {
        assert!(is_actuation(&IntentAction::Switch { on: true }));
        assert!(is_actuation(&IntentAction::Brightness { level: 0.5 }));
        assert!(is_actuation(&IntentAction::Cover {
            command: crate::schemas::CoverCommand::Open
        }));
        assert!(is_actuation(&IntentAction::Lock { locked: true }));
        assert!(!is_actuation(&IntentAction::Query {
            question: "open".to_string()
        }));
    }

    #[test]
    fn stricter_safety_prefers_critical() {
        assert_eq!(
            stricter_safety(SafetyClass::Standard, SafetyClass::Standard),
            SafetyClass::Standard
        );
        assert_eq!(
            stricter_safety(SafetyClass::Critical, SafetyClass::Standard),
            SafetyClass::Critical
        );
        assert_eq!(
            stricter_safety(SafetyClass::Standard, SafetyClass::Critical),
            SafetyClass::Critical
        );
        assert_eq!(
            stricter_safety(SafetyClass::Critical, SafetyClass::Critical),
            SafetyClass::Critical
        );
    }

    #[test]
    fn the_default_policy_is_refuse() {
        assert_eq!(CriticalVoicePolicy::default(), CriticalVoicePolicy::Refuse);
    }

    #[test]
    fn the_constants_keep_their_exact_values() {
        assert_eq!(
            REASON_UNVERIFIED_CRITICAL,
            "critical_target_unverified_speaker"
        );
        assert_eq!(REASON_LLM_DERIVED_CRITICAL, "critical_target_llm_derived");
        assert_eq!(
            REPLY_BLOCKED,
            "I can't do that without verifying who you are."
        );
        assert_eq!(REPLY_ASK, "I need you to approve that.");
        assert_eq!(REPLY_DENIED, "That was denied.");
        assert_eq!(REPLY_UNKNOWN, "I couldn't confirm that.");
        assert_eq!(REPLY_BUSY, "Sorry, I'm busy. Try again in a moment.");
        assert_eq!(REPLY_NO_MATCH, "Sorry, I didn't understand that.");
        assert_eq!(REPLY_DONE, "Done.");
        assert_eq!(REPLY_FAILED, "Sorry, that didn't work.");
        assert_eq!(
            REPLY_READ_ACCESS,
            "I need permission to read that answer. Please approve my access to it."
        );
        assert_ne!(
            REPLY_READ_ACCESS, REPLY_DENIED,
            "an unapproved read grant is not a denial and must not be spoken as one"
        );
    }
}
