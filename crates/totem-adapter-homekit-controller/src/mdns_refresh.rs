//! Live `_hap._tcp` refresh: turns the advertisements a host's mDNS browser sees into
//! accessory-database re-reads and address moves for one running controller.
//!
//! HAP R2 Section 6.4.1 requires an accessory to change its configuration number (`c#`)
//! whenever its accessory database changes, and an accessory that gets a new DHCP lease or
//! restarts on another port announces its new address the same way. This module is the
//! controller's reaction to both:
//!
//! - [`MdnsObservation`] is the raw, untrusted sighting a host hands over (the TXT pairs,
//!   addresses and port `totem-adapter-discovery`'s `mdns-hap` rule already reports).
//! - [`HapAdvertisement::parse`] turns it into a value that can only exist when the TXT
//!   record is a valid HAP record and every address kept is strictly local
//!   ([`LocalEndpoint`]). An advertisement naming only addresses outside the local network
//!   is refused whole and changes nothing.
//! - [`crate::HomeKitControllerAdapter::observe_mdns`] folds it in: an advertisement from
//!   another accessory is ignored, a changed `c#` or a new local address asks the runner for
//!   a re-verify, which re-reads `GET /accessories` and mounts whatever is new.
//! - [`crate::HomeKitControllerAdapter::build_with_mdns`] takes the receiving half of
//!   [`mdns_observation_channel`]; the adapter's own runner drains it, on the runner's task,
//!   so there is no background thread and a test can feed it directly.
//!
//! A new address is only a *candidate* until the accessory proves itself there: the re-verify
//! dials it and runs Pair-Verify against the pinned `AccessoryLTPK`. Only a verified session
//! moves the controller's target; a failed one drops the candidate and the controller keeps
//! the address it last verified. A spoofed advertisement can therefore cost one extra
//! re-verify, never a redirect to an impostor.

use std::convert::Infallible;
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;

use parking_lot::{Mutex, RwLock};
use thiserror::Error;
use tokio::sync::mpsc;

use totem_adapter_sdk::{AdapterRuntime, SdkResult};

use crate::hap_client::{check_target, local_only_policy};
use crate::mdns_watcher::{parse_txt_pairs, ConfigChange, HapTxtRecord, MdnsError};
use crate::store::ControllerPairingStore;
use crate::{run_controller, ControllerShared, HomeKitControllerAdapter, HomeKitControllerConfig};

/// Capacity of the channel [`mdns_observation_channel`] creates.
///
/// A host should `try_send` and drop an advertisement when the channel is full: accessories
/// repeat their announcements, and the newest `c#` is all that matters.
pub const MDNS_OBSERVATION_CHANNEL_CAPACITY: usize = 32;

/// Most addresses accepted from one advertisement.
pub const MAX_ADVERTISED_ADDRESSES: usize = 16;

/// One `_hap._tcp` sighting exactly as a host's mDNS browser reports it. Untrusted.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MdnsObservation {
    /// Decoded TXT `key=value` pairs.
    pub txt: Vec<(String, String)>,
    /// Addresses from the A / AAAA records, as text.
    pub addresses: Vec<String>,
    /// Port from the SRV record.
    pub port: Option<u16>,
}

impl MdnsObservation {
    /// Bundles one sighting.
    pub fn new(txt: Vec<(String, String)>, addresses: Vec<String>, port: Option<u16>) -> Self {
        Self {
            txt,
            addresses,
            port,
        }
    }
}

/// Creates the bounded channel a host feeds and [`HomeKitControllerAdapter::build_with_mdns`]
/// drains.
pub fn mdns_observation_channel() -> (
    mpsc::Sender<MdnsObservation>,
    mpsc::Receiver<MdnsObservation>,
) {
    mpsc::channel(MDNS_OBSERVATION_CHANNEL_CAPACITY)
}

/// Why an advertisement was refused. Nothing in the controller changed.
#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum MdnsRefreshError {
    /// The TXT record is not a valid HAP record.
    #[error(transparent)]
    Txt(#[from] MdnsError),

    /// More addresses than [`MAX_ADVERTISED_ADDRESSES`].
    #[error("the advertisement lists {len} addresses, more than the {MAX_ADVERTISED_ADDRESSES} accepted")]
    TooManyAddresses {
        /// Number of addresses listed.
        len: usize,
    },

    /// The advertisement names port 0.
    #[error("the advertisement names port 0, which no accessory listens on")]
    InvalidPort,

    /// Every usable address is outside the local network (or is a cloud metadata address).
    #[error("the advertisement only names addresses outside the local network (first: {ip}); it was ignored")]
    NonLocalEndpoint {
        /// The first refused address.
        ip: IpAddr,
    },
}

/// An accessory address the strictly local egress policy accepts. There is no other way to
/// build one.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LocalEndpoint(SocketAddr);

impl LocalEndpoint {
    /// Parses `addr` into a local endpoint, refusing anything the controller may not dial.
    pub fn parse(addr: SocketAddr) -> Result<Self, MdnsRefreshError> {
        if addr.port() == 0 {
            return Err(MdnsRefreshError::InvalidPort);
        }
        check_target(&local_only_policy(), addr)
            .map(|()| Self(addr))
            .map_err(|_| MdnsRefreshError::NonLocalEndpoint { ip: addr.ip() })
    }

    /// The socket address.
    pub fn addr(&self) -> SocketAddr {
        self.0
    }
}

/// A parsed `_hap._tcp` advertisement: a valid HAP TXT record and only local endpoints.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HapAdvertisement {
    /// The parsed TXT record.
    pub record: HapTxtRecord,
    /// Every local endpoint advertised, in order, without duplicates. Empty when the
    /// sighting carried no address or no port (a TXT-only update).
    pub endpoints: Vec<LocalEndpoint>,
}

impl HapAdvertisement {
    /// Parses one untrusted sighting.
    ///
    /// Addresses that are not IP literals (or carry an interface scope such as
    /// `fe80::1%en0`, which a socket address cannot hold) are skipped. Addresses outside the
    /// local network are dropped; when nothing local is left and at least one was refused,
    /// the whole advertisement is refused with [`MdnsRefreshError::NonLocalEndpoint`].
    pub fn parse(observation: &MdnsObservation) -> Result<Self, MdnsRefreshError> {
        if observation.addresses.len() > MAX_ADVERTISED_ADDRESSES {
            return Err(MdnsRefreshError::TooManyAddresses {
                len: observation.addresses.len(),
            });
        }
        let record = parse_txt_pairs(&observation.txt)?;
        if observation.port == Some(0) {
            return Err(MdnsRefreshError::InvalidPort);
        }
        // The policy judges the address alone; the port only matters for dialing.
        let probe_port = observation.port.unwrap_or(1);
        let mut local: Vec<IpAddr> = Vec::new();
        let mut refused: Option<IpAddr> = None;
        for raw in &observation.addresses {
            let raw = raw.trim();
            if raw.contains('%') {
                continue;
            }
            let Ok(ip) = raw.parse::<IpAddr>() else {
                continue;
            };
            match LocalEndpoint::parse(SocketAddr::new(ip, probe_port)) {
                Ok(_) => {
                    if !local.contains(&ip) {
                        local.push(ip);
                    }
                }
                Err(_) => {
                    refused.get_or_insert(ip);
                }
            }
        }
        if local.is_empty() {
            if let Some(ip) = refused {
                return Err(MdnsRefreshError::NonLocalEndpoint { ip });
            }
        }
        let endpoints = match observation.port {
            Some(port) => local
                .into_iter()
                .map(|ip| LocalEndpoint(SocketAddr::new(ip, port)))
                .collect(),
            None => Vec::new(),
        };
        Ok(Self { record, endpoints })
    }

    /// `true` when this advertisement is from the accessory paired as `accessory_id`.
    ///
    /// A HAP-IP accessory's pairing identifier is its Device ID, the TXT `id` key
    /// (HAP R2 Section 5.4 and Table 6-7), compared without regard to letter case.
    pub fn is_for(&self, accessory_id: &[u8]) -> bool {
        accessory_id.eq_ignore_ascii_case(self.record.device_id.as_bytes())
    }

    /// The endpoint to move to from `current`, or `None` when `current` is still advertised
    /// (or no endpoint was). IPv4 is preferred, then the advertised order.
    pub fn move_from(&self, current: SocketAddr) -> Option<SocketAddr> {
        if self.endpoints.is_empty() || self.endpoints.iter().any(|e| e.addr() == current) {
            return None;
        }
        self.endpoints
            .iter()
            .find(|endpoint| endpoint.addr().is_ipv4())
            .or_else(|| self.endpoints.first())
            .map(LocalEndpoint::addr)
    }
}

/// What one advertisement did.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MdnsRefresh {
    /// The controller holds no pairing yet, so no advertisement can be matched.
    NotPaired,
    /// The advertisement is from another accessory; it was not folded in.
    OtherAccessory,
    /// Same `c#`, same address: the projected database is current.
    Unchanged {
        /// The configuration number still in force.
        config_number: u32,
    },
    /// A re-verify (and with it a fresh `GET /accessories`) was asked for.
    Refresh {
        /// What the configuration number did.
        change: ConfigChange,
        /// The new local address the re-verify will try first, if the accessory moved.
        moved_to: Option<SocketAddr>,
        /// The re-verify generation requested.
        generation: u64,
    },
}

/// The controller's dial target and the mDNS feed, shared with the runner.
pub(crate) struct RefreshState {
    /// The last address a session was verified at (initially the configured one).
    target: RwLock<SocketAddr>,
    /// A newly advertised address, tried by the next re-verify.
    candidate: Mutex<Option<SocketAddr>>,
    /// The host's mDNS feed while the runner is not draining it.
    feed: Mutex<Option<mpsc::Receiver<MdnsObservation>>>,
}

impl RefreshState {
    pub(crate) fn new(target: SocketAddr, feed: Option<mpsc::Receiver<MdnsObservation>>) -> Self {
        Self {
            target: RwLock::new(target),
            candidate: Mutex::new(None),
            feed: Mutex::new(feed),
        }
    }

    /// The address ordinary synchronization dials.
    pub(crate) fn current_target(&self) -> SocketAddr {
        *self.target.read()
    }

    /// The address a forced re-verify dials: the candidate if any, else the current target.
    pub(crate) fn dial_target(&self) -> SocketAddr {
        self.candidate
            .lock()
            .unwrap_or_else(|| self.current_target())
    }

    fn propose(&self, addr: SocketAddr) {
        *self.candidate.lock() = Some(addr);
    }

    /// Records the outcome of a re-verify that dialed `addr`.
    pub(crate) fn settle(&self, addr: SocketAddr, verified: bool) {
        let mut candidate = self.candidate.lock();
        if verified {
            let previous = std::mem::replace(&mut *self.target.write(), addr);
            if previous != addr {
                tracing::info!(
                    from = %previous,
                    to = %addr,
                    "the HomeKit accessory moved; the controller follows it at its new local address"
                );
            }
        }
        if *candidate == Some(addr) {
            *candidate = None;
        }
    }

    fn take_feed(&self) -> Option<mpsc::Receiver<MdnsObservation>> {
        self.feed.lock().take()
    }

    fn restore_feed(&self, feed: mpsc::Receiver<MdnsObservation>) {
        *self.feed.lock() = Some(feed);
    }
}

/// Settles a re-verify's dial target even when the attempt is dropped by its deadline.
pub(crate) struct DialAttempt<'a> {
    state: &'a RefreshState,
    addr: SocketAddr,
    verified: bool,
}

impl<'a> DialAttempt<'a> {
    pub(crate) fn start(state: &'a RefreshState) -> Self {
        Self {
            addr: state.dial_target(),
            state,
            verified: false,
        }
    }

    pub(crate) fn addr(&self) -> SocketAddr {
        self.addr
    }

    pub(crate) fn verified(mut self) {
        self.verified = true;
    }
}

impl Drop for DialAttempt<'_> {
    fn drop(&mut self) {
        self.state.settle(self.addr, self.verified);
    }
}

/// Folds one sighting into `shared` (see [`HomeKitControllerAdapter::observe_mdns`]).
pub(crate) fn observe(
    shared: &ControllerShared,
    observation: &MdnsObservation,
) -> Result<MdnsRefresh, MdnsRefreshError> {
    let advertisement = HapAdvertisement::parse(observation)?;
    let Ok(Some(accessory)) = shared.resolve_accessory() else {
        return Ok(MdnsRefresh::NotPaired);
    };
    if !advertisement.is_for(&accessory.accessory_id) {
        return Ok(MdnsRefresh::OtherAccessory);
    }
    let change = shared.mdns.lock().observe(&advertisement.record);
    let moved_to = advertisement.move_from(shared.refresh.current_target());
    if let Some(addr) = moved_to {
        shared.refresh.propose(addr);
    }
    if !change.requires_refresh() && moved_to.is_none() {
        return Ok(MdnsRefresh::Unchanged {
            config_number: advertisement.record.config_number,
        });
    }
    let generation = shared.reverify.request_fire_and_forget();
    tracing::info!(
        device_id = %advertisement.record.device_id,
        change = ?change,
        moved_to = ?moved_to,
        "the HomeKit accessory's advertisement changed; re-reading its accessory database"
    );
    Ok(MdnsRefresh::Refresh {
        change,
        moved_to,
        generation,
    })
}

/// Drains the host's mDNS feed for as long as the runner runs. Never returns: a closed feed
/// simply leaves nothing to drain.
async fn pump(shared: &ControllerShared, feed: &mut mpsc::Receiver<MdnsObservation>) -> Infallible {
    while let Some(observation) = feed.recv().await {
        match observe(shared, &observation) {
            Ok(outcome) => tracing::debug!(?outcome, "folded in a HomeKit mDNS advertisement"),
            Err(error) => tracing::debug!(%error, "ignored a HomeKit mDNS advertisement"),
        }
    }
    std::future::pending().await
}

/// Runs the controller, draining the host's mDNS feed on the same task when there is one.
pub(crate) async fn run_with_feed(
    runtime: AdapterRuntime,
    shared: Arc<ControllerShared>,
) -> SdkResult<()> {
    let Some(mut feed) = shared.refresh.take_feed() else {
        return run_controller(runtime, shared).await;
    };
    let outcome = tokio::select! {
        outcome = run_controller(runtime, Arc::clone(&shared)) => outcome,
        never = pump(&shared, &mut feed) => match never {},
    };
    // A supervisor restart of the runner picks the same feed up again.
    shared.refresh.restore_feed(feed);
    outcome
}

impl HomeKitControllerAdapter {
    /// Builds the Adapter like [`HomeKitControllerAdapter::build`], draining `observations`
    /// (from [`mdns_observation_channel`]) while it runs.
    ///
    /// Each sighting goes through [`HomeKitControllerAdapter::observe_mdns`]; a refused one
    /// is logged at debug level and changes nothing.
    pub fn build_with_mdns(
        config: HomeKitControllerConfig,
        store: Arc<dyn ControllerPairingStore>,
        observations: mpsc::Receiver<MdnsObservation>,
    ) -> SdkResult<Self> {
        Self::build_inner(config, store, Some(observations))
    }

    /// Folds one `_hap._tcp` sighting into this controller.
    ///
    /// - The sighting is parsed first ([`HapAdvertisement::parse`]); a refused one returns
    ///   the error and changes nothing, including an advertisement that names only
    ///   addresses outside the local network.
    /// - A sighting from any accessory other than the paired one is
    ///   [`MdnsRefresh::OtherAccessory`] and is not folded in.
    /// - A changed `c#`, or a local address the controller is not using, asks the runner
    ///   for a re-verify: a fresh Pair-Verify against the pinned `AccessoryLTPK` (at the new
    ///   address first, when it moved), a fresh `GET /accessories`, and every new Thing
    ///   mounted. Pair-Setup is never attempted.
    pub fn observe_mdns(
        &self,
        observation: &MdnsObservation,
    ) -> Result<MdnsRefresh, MdnsRefreshError> {
        observe(&self.shared, observation)
    }

    /// The accessory address ordinary synchronization dials: the configured one until a
    /// session is verified at an address the accessory advertised instead.
    pub fn current_target(&self) -> SocketAddr {
        self.shared.refresh.current_target()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn txt(id: &str, config_number: u32) -> Vec<(String, String)> {
        vec![
            ("id".to_string(), id.to_string()),
            ("c#".to_string(), config_number.to_string()),
            ("s#".to_string(), "1".to_string()),
        ]
    }

    fn sighting(addresses: &[&str], port: Option<u16>) -> MdnsObservation {
        MdnsObservation::new(
            txt("AA:BB:CC:DD:EE:FF", 3),
            addresses.iter().map(|a| (*a).to_string()).collect(),
            port,
        )
    }

    #[test]
    fn only_local_endpoints_can_be_built() {
        for local in [
            "127.0.0.1:51826",
            "192.168.1.20:51826",
            "10.0.0.5:1",
            "[fe80::1]:80",
        ] {
            let addr: SocketAddr = local.parse().expect("static address");
            assert_eq!(LocalEndpoint::parse(addr).expect(local).addr(), addr);
        }
        for refused in [
            "203.0.113.10:80",
            "8.8.8.8:53",
            "169.254.169.254:80",
            "0.0.0.0:80",
        ] {
            let addr: SocketAddr = refused.parse().expect("static address");
            assert!(matches!(
                LocalEndpoint::parse(addr),
                Err(MdnsRefreshError::NonLocalEndpoint { .. })
            ));
        }
        assert_eq!(
            LocalEndpoint::parse("127.0.0.1:0".parse().expect("static")),
            Err(MdnsRefreshError::InvalidPort)
        );
    }

    #[test]
    fn a_public_only_advertisement_is_refused_and_mixed_ones_keep_the_local_part() {
        assert!(matches!(
            HapAdvertisement::parse(&sighting(&["203.0.113.10"], Some(80))),
            Err(MdnsRefreshError::NonLocalEndpoint { .. })
        ));
        let mixed = HapAdvertisement::parse(&sighting(
            &[
                "203.0.113.10",
                "fe80::1%en0",
                "not-an-ip",
                "192.168.1.20",
                "192.168.1.20",
            ],
            Some(8080),
        ))
        .expect("the local address survives");
        assert_eq!(
            mixed.endpoints,
            vec![LocalEndpoint("192.168.1.20:8080".parse().expect("static"))]
        );
        let txt_only = HapAdvertisement::parse(&sighting(&[], None)).expect("TXT-only update");
        assert!(txt_only.endpoints.is_empty());
        assert!(matches!(
            HapAdvertisement::parse(&sighting(&["127.0.0.1"], Some(0))),
            Err(MdnsRefreshError::InvalidPort)
        ));
        let many: Vec<&str> = vec!["127.0.0.1"; MAX_ADVERTISED_ADDRESSES + 1];
        assert!(matches!(
            HapAdvertisement::parse(&sighting(&many, Some(80))),
            Err(MdnsRefreshError::TooManyAddresses { .. })
        ));
        let mut bad = sighting(&["127.0.0.1"], Some(80));
        bad.txt[1].1 = "0".to_string();
        assert!(matches!(
            HapAdvertisement::parse(&bad),
            Err(MdnsRefreshError::Txt(_))
        ));
    }

    #[test]
    fn the_address_in_use_is_kept_and_ipv4_is_preferred_for_a_move() {
        let ad = HapAdvertisement::parse(&sighting(&["fd00::5", "192.168.1.20"], Some(80)))
            .expect("parse");
        assert_eq!(
            ad.move_from("192.168.1.20:80".parse().expect("static")),
            None
        );
        assert_eq!(
            ad.move_from("192.168.1.9:80".parse().expect("static")),
            Some("192.168.1.20:80".parse().expect("static"))
        );
        assert!(ad.is_for(b"aa:bb:cc:dd:ee:ff"));
        assert!(!ad.is_for(b"02:00:00:00:00:01"));
    }

    #[test]
    fn only_a_verified_dial_moves_the_target() {
        let configured: SocketAddr = "192.168.1.9:80".parse().expect("static");
        let moved: SocketAddr = "192.168.1.20:80".parse().expect("static");
        let state = RefreshState::new(configured, None);
        state.propose(moved);
        {
            let attempt = DialAttempt::start(&state);
            assert_eq!(attempt.addr(), moved);
            // Dropped without verifying: an impostor at the new address.
        }
        assert_eq!(state.current_target(), configured);
        assert_eq!(
            state.dial_target(),
            configured,
            "a failed candidate is forgotten"
        );

        state.propose(moved);
        DialAttempt::start(&state).verified();
        assert_eq!(state.current_target(), moved);
        assert_eq!(state.dial_target(), moved);
    }
}
