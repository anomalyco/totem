//! Trust boundary and provenance stamping for federated peer links.
//!
//! Remote peer events default to [`PeerTrustLevel::Untrusted`] until a peer is
//! explicitly paired, monotonically tainting inbound events with
//! [`Origin::ExternalUntrusted`] while always routing them through the local
//! `GrantTable`.

use serde::{Deserialize, Serialize};
use totem_adapter_sdk::totem_core::{Origin, Path, Provenance};

/// Trust classification of a remote federated peer.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PeerTrustLevel {
    /// Default before explicit pairing: every inbound event is monotonically
    /// stamped with `Origin::ExternalUntrusted` (`tainted_by_external = true`).
    #[default]
    Untrusted,
    /// Explicitly paired peer authenticated with a Hub-issued capability token.
    /// Monotonically preserves any incoming taint flags and clamps `Origin::Human`
    /// to `Origin::Adapter` unless `allow_human_origin` is explicitly enabled.
    Paired,
}

/// Trust boundary configuration enforced on every event arriving from a peer.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PeerTrustPolicy {
    pub level: PeerTrustLevel,
    /// When `true` on a `Paired` peer, permits forwarding `Origin::Human` without
    /// clamping to `Origin::Adapter`. Ignored for `Untrusted` peers.
    #[serde(default)]
    pub allow_human_origin: bool,
    /// Optional local subtree boundary checked before emitting on the local bus
    /// (defense-in-depth alongside the mandatory local `GrantTable` evaluation).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub allowed_local_prefix: Option<Path>,
}

impl Default for PeerTrustPolicy {
    fn default() -> Self {
        Self::untrusted()
    }
}

impl PeerTrustPolicy {
    /// Fail-safe default policy treating remote events as untrusted external input.
    pub fn untrusted() -> Self {
        Self {
            level: PeerTrustLevel::Untrusted,
            allow_human_origin: false,
            allowed_local_prefix: None,
        }
    }

    /// Policy for an explicitly paired peer (clamps forged `Human` origin to `Adapter`).
    pub fn paired() -> Self {
        Self {
            level: PeerTrustLevel::Paired,
            allow_human_origin: false,
            allowed_local_prefix: None,
        }
    }

    /// Restricts inbound events to paths under `prefix` as defense-in-depth.
    pub fn with_allowed_prefix(mut self, prefix: Path) -> Self {
        self.allowed_local_prefix = Some(prefix);
        self
    }

    /// Allows a paired peer to preserve `Origin::Human` on forwarded events.
    pub fn with_allow_human_origin(mut self, allow: bool) -> Self {
        self.allow_human_origin = allow;
        self
    }

    /// Monotonically stamps inbound provenance according to this peer's trust level.
    ///
    /// Existing `tainted_by_external` and `llm_derived` flags can NEVER be cleared.
    pub fn apply_inbound_provenance(&self, incoming: &Provenance) -> Provenance {
        match self.level {
            PeerTrustLevel::Untrusted => Provenance::derive(incoming, Origin::ExternalUntrusted),
            PeerTrustLevel::Paired => {
                let effective_origin = match incoming.origin {
                    Origin::ExternalUntrusted => Origin::ExternalUntrusted,
                    Origin::LlmDerived => Origin::LlmDerived,
                    Origin::Human if self.allow_human_origin => Origin::Human,
                    Origin::PhysicalControl | Origin::Human | Origin::Adapter => Origin::Adapter,
                };
                Provenance::derive(incoming, effective_origin)
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn untrusted_peer_always_taints_inbound_events() {
        let policy = PeerTrustPolicy::untrusted();
        let claimed_human = Provenance::from_origin(Origin::Human);
        let stamped = policy.apply_inbound_provenance(&claimed_human);
        assert_eq!(stamped.origin, Origin::ExternalUntrusted);
        assert!(stamped.tainted_by_external);
        assert!(!stamped.llm_derived);

        let llm = Provenance::from_origin(Origin::LlmDerived);
        let stamped_llm = policy.apply_inbound_provenance(&llm);
        assert!(stamped_llm.tainted_by_external);
        assert!(stamped_llm.llm_derived);
        assert!(stamped_llm.is_tainted_llm());
    }

    #[test]
    fn paired_peer_preserves_taint_and_clamps_human_origin_by_default() {
        let policy = PeerTrustPolicy::paired();
        let claimed_human = Provenance::from_origin(Origin::Human);
        let stamped = policy.apply_inbound_provenance(&claimed_human);
        assert_eq!(stamped.origin, Origin::Adapter);
        assert!(!stamped.tainted_by_external);

        let tainted = Provenance {
            origin: Origin::Adapter,
            tainted_by_external: true,
            llm_derived: true,
        };
        let preserved = policy.apply_inbound_provenance(&tainted);
        assert!(preserved.tainted_by_external);
        assert!(preserved.llm_derived);
    }
}
