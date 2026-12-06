//! Household principal roles and their least-privilege default Grant sets.
//!
//! A role fixes the authoritative [`PrincipalKind`] and [`SubscriberClass`] the bus
//! stamps on every Event a principal emits, plus the default [`Grant`]s installed when
//! a principal is minted. Defaults are conservative: `Guest` may request only comfort
//! schema families, `Agent` is constrained against tainted input, rate limited and
//! never allowed to approve, mount, register schemas or spawn children.

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use totem_adapter_sdk::totem_core::{
    BusAction, CoreError, Grant, GrantConstraints, GrantEffect, GrantTarget, Path, PathGlob,
    PrincipalId, PrincipalKind, RateLimit, SchemaName, SchemaPattern, SubscriberClass,
};

/// Persisted household principal.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PrincipalRecord {
    pub principal: PrincipalId,
    pub role: PrincipalRole,
    pub display_name: String,
    pub kind: PrincipalKind,
    pub subscriber_class: SubscriberClass,
    pub revoked: bool,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
}

/// Household role of a minted principal.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PrincipalRole {
    /// Full household administrator.
    Admin,
    /// Household member: controls devices, asks the owner before acting on locks, garage
    /// doors, covers, valves and the alarm, and never answers approvals.
    Family,
    /// Visitor with read-only and constrained comfort access.
    Guest,
    /// Autonomous language-model agent.
    Agent,
}

impl PrincipalRole {
    /// Parses a role name (`admin`, `family`, `guest`, `agent`).
    pub fn parse(s: &str) -> Result<Self, CoreError> {
        match s.trim().to_ascii_lowercase().as_str() {
            "admin" => Ok(Self::Admin),
            "family" => Ok(Self::Family),
            "guest" => Ok(Self::Guest),
            "agent" => Ok(Self::Agent),
            other => Err(CoreError::Adapter(format!(
                "unknown principal role '{other}'"
            ))),
        }
    }

    /// Canonical lowercase name persisted in the state store.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Admin => "admin",
            Self::Family => "family",
            Self::Guest => "guest",
            Self::Agent => "agent",
        }
    }

    /// Authoritative bus-stamped [`PrincipalKind`] for this role.
    pub fn principal_kind(self) -> PrincipalKind {
        match self {
            Self::Admin | Self::Family | Self::Guest => PrincipalKind::Human,
            Self::Agent => PrincipalKind::LlmAgent,
        }
    }

    /// Fixed [`SubscriberClass`] for this role.
    pub fn subscriber_class(self) -> SubscriberClass {
        match self {
            Self::Admin | Self::Family | Self::Guest => SubscriberClass::Standard,
            Self::Agent => SubscriberClass::Agent,
        }
    }

    /// Least-privilege default Grants for a freshly minted principal in this role.
    pub fn default_grants(self, principal: &PrincipalId) -> Vec<Grant> {
        match self {
            Self::Admin => Self::admin_grants(principal),
            Self::Family => Self::family_grants(principal),
            Self::Guest => Self::guest_grants(principal),
            Self::Agent => Self::agent_grants(principal),
        }
    }

    fn admin_grants(principal: &PrincipalId) -> Vec<Grant> {
        let mut grants = Vec::new();
        for action in [
            BusAction::Emit,
            BusAction::Receive,
            BusAction::Request,
            BusAction::Mount,
            BusAction::Approve,
            BusAction::RegisterSchema,
        ] {
            grants.push(rule(
                principal,
                action,
                any_target(),
                SchemaPattern::Any,
                GrantEffect::Allow,
                true,
            ));
        }
        grants
    }

    fn family_grants(principal: &PrincipalId) -> Vec<Grant> {
        let mut grants = Vec::new();

        for action in [BusAction::Receive, BusAction::Emit] {
            grants.push(rule(
                principal,
                action,
                any_target(),
                SchemaPattern::Any,
                GrantEffect::Allow,
                true,
            ));
        }
        // Approvals are the owner's (and admins'): a member who could answer them could allow
        // what they were told to ask for, or what another member asked for.
        grants.push(rule(
            principal,
            BusAction::Approve,
            any_target(),
            SchemaPattern::Any,
            GrantEffect::Deny,
            false,
        ));

        // Household secrets and identity state are never readable or actionable by
        // non-admin roles. Deny wins monotonically over any broader Allow.
        for denied_path in ["/adapters/vault/**", "/adapters/state/**"] {
            for action in [BusAction::Receive, BusAction::Request, BusAction::Emit] {
                grants.push(rule(
                    principal,
                    action,
                    glob_target(denied_path),
                    SchemaPattern::Any,
                    GrantEffect::Deny,
                    false,
                ));
            }
        }

        // Standard requests follow newly mounted non-Critical Things across restarts;
        // totem-core still always downgrades Critical schemas on newly mounted Things.
        grants.push(rule(
            principal,
            BusAction::Request,
            any_target(),
            SchemaPattern::Any,
            GrantEffect::Allow,
            true,
        ));

        // Critical schema families require an explicit human approval.
        for family in ["lock", "cover", "alarm", "security"] {
            grants.push(rule(
                principal,
                BusAction::Request,
                any_target(),
                SchemaPattern::Family(family.to_string()),
                GrantEffect::Ask,
                false,
            ));
        }

        grants
    }

    fn guest_grants(principal: &PrincipalId) -> Vec<Grant> {
        let mut grants = Vec::new();

        grants.push(rule(
            principal,
            BusAction::Receive,
            any_target(),
            SchemaPattern::Any,
            GrantEffect::Allow,
            true,
        ));
        for denied_path in ["/adapters/vault/**", "/adapters/state/**", "/system/**"] {
            grants.push(rule(
                principal,
                BusAction::Receive,
                glob_target(denied_path),
                SchemaPattern::Any,
                GrantEffect::Deny,
                false,
            ));
        }
        // Locks, garage doors, covers, valves, the alarm and printers are never shown to a guest,
        // whenever they were added. A rule by kind, so what a guest sees never depends on
        // whether a device was added before or after the guest's token was made.
        for family in guest_unseen_families() {
            grants.push(rule(
                principal,
                BusAction::Receive,
                any_target(),
                SchemaPattern::Family(family),
                GrantEffect::Deny,
                false,
            ));
        }
        // Routines and scenes stay hidden from guests; the answer to their own toggle does not.
        // Every message the routines engine answers or sends is refused but the toggle's, so a
        // message added to the engine later is hidden too.
        for family in guest_hidden_routine_families() {
            grants.push(rule(
                principal,
                BusAction::Receive,
                glob_target("/adapters/flow/**"),
                SchemaPattern::Family(family),
                GrantEffect::Deny,
                false,
            ));
        }

        // Guests may request only explicit safe comfort families. Never a wildcard
        // schema Allow: any new family must be added deliberately.
        for family in GUEST_FAMILIES {
            grants.push(rule(
                principal,
                BusAction::Request,
                any_target(),
                SchemaPattern::Family(family.to_string()),
                GrantEffect::Allow,
                true,
            ));
        }
        // A toggle is asked of the routines engine, which sends it as the guest: it reaches
        // only what the guest may turn on and off directly (decision 0008).
        grants.push(toggle_rule(principal));

        // Nothing the hub's own parts answer is a comfort control: every comfort family is
        // refused there (other families have no Allow at all).
        for family in GUEST_FAMILIES {
            grants.push(rule(
                principal,
                BusAction::Request,
                glob_target("/adapters/**"),
                SchemaPattern::Family(family.to_string()),
                GrantEffect::Deny,
                false,
            ));
        }
        grants.push(rule(
            principal,
            BusAction::Request,
            glob_target("/system/**"),
            SchemaPattern::Any,
            GrantEffect::Deny,
            false,
        ));
        for family in ["lock", "cover", "alarm", "security"] {
            grants.push(rule(
                principal,
                BusAction::Request,
                any_target(),
                SchemaPattern::Family(family.to_string()),
                GrantEffect::Deny,
                false,
            ));
        }

        for action in [
            BusAction::Emit,
            BusAction::Approve,
            BusAction::Mount,
            BusAction::RegisterSchema,
            BusAction::Spawn,
        ] {
            grants.push(rule(
                principal,
                action,
                any_target(),
                SchemaPattern::Any,
                GrantEffect::Deny,
                false,
            ));
        }

        grants
    }

    fn agent_grants(principal: &PrincipalId) -> Vec<Grant> {
        let mut grants = Vec::new();

        grants.push(rule(
            principal,
            BusAction::Receive,
            any_target(),
            SchemaPattern::Any,
            GrantEffect::Allow,
            true,
        ));
        // The routines engine is readable so an assistant hears its answers about routines and
        // scenes; it can only ask the questions granted below.
        for denied_path in ["/adapters/vault/**", "/adapters/state/**", "/system/**"] {
            grants.push(rule(
                principal,
                BusAction::Receive,
                glob_target(denied_path),
                SchemaPattern::Any,
                GrantEffect::Deny,
                false,
            ));
        }

        // Agents may act only on standard comfort families, never on tainted input,
        // and are bounded by a strict request rate and hop budget. Every grant carries the same
        // limit, so the bus counts them as one budget: 30 changes a minute in all, whatever
        // their kind (decision 0009).
        let constraints = GrantConstraints {
            max_rate: Some(RateLimit {
                max_events: 30,
                window_ms: 60_000,
                cooldown_ms: None,
            }),
            deny_tainted_llm: true,
            expires_at: None,
            max_hops: Some(4),
        };
        for family in [
            "switch",
            // A switch held in the hub flips itself: the same change as turning it on or off.
            "switch.toggle.request",
            "brightness",
            "color_temp",
            "thermostat",
            "fan",
            "media",
            "scene",
            // Numbers, choices, counters and timers that live in the hub: the assistant is told
            // it may set them.
            "helper.number.request",
            "helper.select.request",
            "helper.counter.request",
            "helper.timer.request",
            // A scene keeps a number, a choice or a counter as the state it reported, and puts it
            // back by sending that state, which the device takes as setting the same value (within
            // its own range) it would set when asked directly. So a scene the assistant activates
            // sets them as the assistant may directly, never less.
            "helper.number",
            "helper.select",
            "helper.counter",
        ] {
            grants.push(
                rule(
                    principal,
                    BusAction::Request,
                    any_target(),
                    SchemaPattern::Family(family.to_string()),
                    GrantEffect::Allow,
                    true,
                )
                .with_constraints(constraints.clone()),
            );
        }

        // A toggle is asked of the routines engine, which sends it as the assistant, marked
        // and counted as the assistant's own change (decision 0008); the request to the engine
        // itself is not counted again.
        grants.push(toggle_rule(principal).with_constraints(GrantConstraints {
            max_rate: None,
            ..constraints.clone()
        }));

        // Seeing routines and scenes and activating a scene, as `docs/security.md` promises.
        // The routines engine sends a scene's changes as the assistant (decision 0008), so a
        // lock or alarm in a scene is refused as it would be directly. Activating a scene is
        // an action and counts, as each change it makes does; reading changes nothing and is
        // never counted.
        for (schema, counted) in [
            ("flow.list.request@1", false),
            ("scene.list.request@1", false),
            ("scene.activate.request@1", true),
        ] {
            let constraints = if counted {
                constraints.clone()
            } else {
                GrantConstraints {
                    max_rate: None,
                    ..constraints.clone()
                }
            };
            grants.push(
                rule(
                    principal,
                    BusAction::Request,
                    GrantTarget::ExactPath(
                        Path::new("/adapters/flow").expect("static routines engine path is valid"),
                    ),
                    SchemaPattern::Exact(
                        SchemaName::parse(schema).expect("static routines schema is valid"),
                    ),
                    GrantEffect::Allow,
                    true,
                )
                .with_constraints(constraints),
            );
        }

        for action in [
            BusAction::Approve,
            BusAction::Mount,
            BusAction::RegisterSchema,
            BusAction::Spawn,
        ] {
            grants.push(rule(
                principal,
                action,
                any_target(),
                SchemaPattern::Any,
                GrantEffect::Deny,
                false,
            ));
        }
        for family in ["lock", "cover", "alarm", "security"] {
            grants.push(rule(
                principal,
                BusAction::Request,
                any_target(),
                SchemaPattern::Family(family.to_string()),
                GrantEffect::Deny,
                false,
            ));
        }

        grants
    }

    /// Grants an older hub minted for this role that the role no longer has. The hub drops
    /// them from a token's live access when it starts, so a token keeps working as its role
    /// is defined now.
    pub fn retired_grant(self, grant: &Grant) -> bool {
        let everywhere = grant.target == any_target() && grant.schema == SchemaPattern::Any;
        match self {
            // Members never answer approvals.
            Self::Family => {
                grant.action == BusAction::Approve && grant.effect == GrantEffect::Allow && everywhere
            }
            // The routines engine was unreadable, so an assistant never heard its answers.
            Self::Agent => {
                grant.action == BusAction::Receive
                    && grant.effect == GrantEffect::Deny
                    && grant.schema == SchemaPattern::Any
                    && grant.target == glob_target("/adapters/flow/**")
            }
            // Guests reached nothing under /adapters and heard nothing from the routines engine,
            // so they could not toggle what they may turn on and off.
            Self::Guest => {
                grant.effect == GrantEffect::Deny
                    && grant.schema == SchemaPattern::Any
                    && ((grant.action == BusAction::Request && grant.target == glob_target("/adapters/**"))
                        || (grant.action == BusAction::Receive && grant.target == glob_target("/adapters/flow/**")))
            }
            Self::Admin => false,
        }
    }
}

/// The everyday families a guest may request. A switch held in the hub also flips itself on
/// `switch.toggle.request@1`, which is the same change as turning it on or off.
const GUEST_FAMILIES: [&str; 10] = [
    "switch",
    "switch.toggle.request",
    "brightness",
    "color_temp",
    "thermostat",
    "fan",
    "media",
    "scene",
    "reading",
    "state",
];

/// The kinds of device a guest never sees: every family the hub reads a lock, garage door,
/// cover, valve, the alarm or a 3D printer from, whichever integration reports it (the hub's
/// own `cover@1`, HomeKit accessories' `blind@1`, `door@1` and `window@1`, MQTT's
/// `lock.state@1` and `cover.command.request@1`, and so on), the states they report and the
/// requests they take.
const GUEST_UNSEEN_BASES: [&str; 18] = [
    "lock",
    "cover",
    "blind",
    "door",
    "window",
    "garage",
    "garage_door",
    "gate",
    "valve",
    "irrigation",
    "irrigation.status",
    "irrigation.control",
    "alarm",
    "alarm.control",
    "alarm.event",
    "security",
    "security_system",
    "printer3d",
];

/// Each of [`GUEST_UNSEEN_BASES`] with the endings integrations give their states, commands,
/// requests and answers (`lock.state`, `cover.command.request`, `valve.request`).
fn guest_unseen_families() -> Vec<String> {
    const ENDINGS: [&str; 8] = [
        "",
        ".state",
        ".request",
        ".response",
        ".set",
        ".command",
        ".command.request",
        ".command.response",
    ];
    let mut families: Vec<String> = GUEST_UNSEEN_BASES
        .iter()
        .flat_map(|base| ENDINGS.iter().map(move |ending| format!("{base}{ending}")))
        .collect();
    families.sort();
    families.dedup();
    families
}

/// The routines engine's message families a guest never hears: every one but the toggle's.
fn guest_hidden_routine_families() -> Vec<String> {
    let mut families: Vec<String> = totem_adapter_flow::flow_management_schemas()
        .iter()
        .map(|schema| schema.name.family().to_string())
        .filter(|family| !family.starts_with("device.toggle."))
        .collect();
    families.sort();
    families.dedup();
    families
}

/// The routines engine's path, where a toggle is asked for.
const ROUTINES_ENGINE: &str = "/adapters/flow";

/// The request that asks the routines engine to toggle a device.
const TOGGLE_REQUEST: &str = "device.toggle.request@1";

/// Asking the routines engine to toggle a device (and nothing else there).
fn toggle_rule(principal: &PrincipalId) -> Grant {
    rule(
        principal,
        BusAction::Request,
        GrantTarget::ExactPath(Path::new(ROUTINES_ENGINE).expect("static routines engine path is valid")),
        SchemaPattern::Exact(SchemaName::parse(TOGGLE_REQUEST).expect("static toggle schema is valid")),
        GrantEffect::Allow,
        true,
    )
}

fn any_target() -> GrantTarget {
    GrantTarget::PathGlob(PathGlob::any())
}

fn glob_target(raw: &str) -> GrantTarget {
    // Every call site passes a static literal accepted by `PathGlob::new`; a typo
    // fails loudly at construction rather than silently widening access.
    GrantTarget::PathGlob(PathGlob::new(raw).expect("static grant glob literal is valid"))
}

fn rule(
    principal: &PrincipalId,
    action: BusAction,
    target: GrantTarget,
    schema: SchemaPattern,
    effect: GrantEffect,
    follow_new: bool,
) -> Grant {
    Grant::new(
        principal.clone(),
        action,
        target,
        schema,
        effect,
        PrincipalId::root(),
    )
    .with_follow_new(follow_new)
}
