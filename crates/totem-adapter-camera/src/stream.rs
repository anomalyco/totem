//! Out-of-band stream offer broker: the adapter-side half of Invariant 10.
//!
//! # Why the token is never emitted (invariant 10)
//!
//! Invariant 10 of [research/PRIMITIVES.md](../../../research/PRIMITIVES.md) says stream
//! handles are *redeemed, not carried*: "An event carries a handle id, never a usable token or
//! URL, so a stored event is not a key." A camera stream is a long-lived capability, and the
//! event bus is a broadcast medium whose events may be retained, replayed, recorded by a
//! storage adapter and read by agents. Anything put on an event is therefore readable by
//! every granted subscriber, forever, and `totem-core` stores nothing itself but a recorder
//! adapter may (principle 8, invariant 11).
//!
//! So [`StreamBroker::mint_offer`] mints a short-lived, grant-epoch-bound
//! [`StreamCapabilityToken`](totem_adapter_sdk::totem_core::StreamCapabilityToken) for **this adapter's own
//! principal**, keeps it in a bounded in-process table under a fresh handle id, and returns
//! only the [`StreamOffer`] payload: handle id, source id, proxy path, grant epoch and
//! expiry. The token, its HMAC signature and the `Authorization: Bearer` string never leave
//! this process through the bus. A stored `camera.stream.offer@1` event is a pointer to
//! nothing.
//!
//! # What is actually enforced, precisely
//!
//! Three separate checks, and it matters which principal each one covers.
//!
//! 1. **The token is bound to the camera adapter's own principal and its grant epoch.**
//!    `AdapterContext::mint_stream_token` can only mint for the calling adapter, so the token
//!    inside an offer is always for `/adapters/totem-adapter-camera` (or whatever principal
//!    the adapter was mounted as). [`StreamBroker::redeem`] re-verifies the HMAC signature,
//!    the TTL **and the live grant epoch** through
//!    [`AdapterContext::verify_stream_token`](totem_adapter_sdk::totem_core::AdapterContext), which compares the
//!    token's epoch against that principal's *current* epoch. Revoking **any** grant for the
//!    camera adapter's principal advances that epoch, which makes every outstanding offer
//!    unredeemable at once, with no table sweep and no cooperation from the holder.
//! 2. **A handle is redeemable only by the principal that requested it.**
//!    [`StreamBroker::mint_offer`] records the requesting [`PrincipalId`] in the offer entry,
//!    and [`StreamBroker::redeem`] takes the redeeming principal and refuses a mismatch with
//!    [`CameraError::TokenRejected`], whose message names neither the handle nor any token.
//!    A principal that merely observed a handle id on the bus, in a log or in a stored event
//!    cannot redeem it. Redemption is also single use: a successful entry is removed before
//!    the caller gets the bearer, so a handle that leaks into a support ticket is already
//!    dead.
//! 3. **`totem-media-proxy` re-checks that principal for the whole session.**
//!    Handing out a bearer is not the end of the check. The proxy verifies the same token on
//!    `GET /streams/{source_id}`, re-runs a live `BusAction::Receive` grant check for the
//!    token's principal on the camera Thing, watches that principal's `GrantEpoch` and
//!    re-authorizes on a timer and before every forwarded chunk. Revoking any grant for the
//!    camera adapter's principal therefore kills every outstanding offer **and** every live
//!    stream *mid-chunk*. The URL this broker builds carries no credential of its own: the
//!    bearer is a separate `Authorization` header, and query-string credentials are never
//!    accepted.
//!
//! # Documented limitation: a viewer's own revocation is not enforced mid-stream
//!
//! Invariant 10 says "revoking a grant kills a live stream". That holds here **only for the
//! camera adapter's own grants** (check 3 above). A *viewer's* grant is checked when the
//! viewer submits `camera.stream.request@1`, because the bus checks every request against
//! grants; but the token inside the resulting offer is minted for the camera adapter's
//! principal, not for the viewer, because the public
//! [`AdapterContext::mint_stream_token`](totem_adapter_sdk::totem_core::AdapterContext) API can only mint for the
//! calling adapter and cannot mint on behalf of an authenticated session. Consequently:
//!
//! - revoking a viewer's grant takes effect at that viewer's **next**
//!   `camera.stream.request@1` (which the bus then denies), **not** mid-stream;
//! - a stream already opened stays open until the camera adapter's own grant epoch advances
//!   or the offer's TTL runs out.
//!
//! Closing this gap needs a core API that mints a stream capability token **for an
//! authenticated session's principal** (for example a `PrincipalSession::mint_stream_token`),
//! so the offer's token is bound to the viewer and the proxy's whole-session check applies to
//! the viewer's grant. That is a `totem-core` change and is out of this crate's fence; it is
//! recorded here as a known limitation, not papered over.
//!
//! # Why the table is bounded
//!
//! The table is the only place a usable credential lives, so it must not be a place an
//! attacker or a chatty flow can grow without limit, and one principal must not be able to
//! spend another principal's budget. Every entry expires on its own (at most
//! [`MAX_OFFER_TTL_SECS`]), [`StreamBroker::prune_expired`] drops the dead ones, and
//! [`StreamBroker::mint_offer`] refuses a new offer for a principal that already holds
//! [`StreamBrokerConfig::max_offers_per_principal`] outstanding offers (default
//! [`DEFAULT_MAX_OFFERS_PER_PRINCIPAL`]).
//!
//! Two rules keep one principal from locking every other principal out:
//!
//! 1. **A principal can never hold more than half the table.**
//!    [`StreamBrokerConfig::validate`] requires
//!    `max_offers_per_principal * 2 <= max_offers`, so the per-principal cap is always at most
//!    half the global capacity and one principal can never fill the table on its own.
//! 2. **A full table is not a refusal.** When the table is full and the newcomer is below its
//!    own cap, the **globally oldest** entry belonging to a principal that currently holds more
//!    than its fair share is evicted. A principal's fair share is
//!    `max(1, max_offers / principals)`, counting the newcomer, so a newcomer that pushes the
//!    number of holders up shrinks everyone's share and the heaviest holders give way first.
//!    Only when no principal is over its fair share is the newcomer refused with
//!    [`CameraError::OfferLimit`], and that message carries no occupancy count.
//!
//! # Who the redeemer is
//!
//! [`StreamBroker::redeem`] takes the redeeming [`PrincipalId`] **as asserted by the in-process
//! caller**. The broker cannot authenticate it: it has no session, no token of the caller's and
//! no access to the grant table beyond the adapter's own context. A gateway (HTTP, MCP, CLI)
//! that calls `redeem` **must** therefore authenticate the caller first and pass the
//! authenticated principal, because passing someone else's principal is exactly how a handle
//! would be stolen. **No production code path in this crate redeems an offer**: the adapter
//! only mints, and every redemption in the test suites is driven by a test acting as that
//! gateway.
//!
//! # Invariants upheld here
//!
//! - 10: no token, signature or bearer is ever placed in an offer payload, and redemption is
//!   an in-process call rather than a bus message. The whole-session revocation guarantee
//!   covers the camera adapter's principal only; see the limitation above.
//! - 11: nothing here is a secret on the bus; the credential stays in the adapter.
//! - 13: authorization is re-resolved at redemption time against the live grant table.
//! - Boundedness: the offer table, every proxy path and every string taken from
//!   configuration are capped by documented constants; nothing is unbounded and nothing is
//!   truncated into a security decision.

use std::collections::VecDeque;
use std::fmt;

use chrono::{DateTime, Utc};
use parking_lot::Mutex;
use totem_adapter_sdk::totem_core::{
    AdapterContext, GrantTarget, PrincipalId, SchemaPattern, StreamCapabilityToken, ThingId,
};
use totem_media_proxy::{is_valid_source_id, media_stream_schema_name, MediaStreamKind};
use url::Url;
use uuid::Uuid;

use crate::error::{CameraError, CameraResult};
use crate::schemas::{
    clamp_offer_ttl, StreamOffer, DEFAULT_OFFER_TTL_SECS, MAX_OFFER_TTL_SECS, MIN_OFFER_TTL_SECS,
};

/// Hard upper bound on [`StreamBrokerConfig::max_offers`].
///
/// One adapter serves a handful of cameras; 1024 in-flight capabilities is far beyond any
/// legitimate need and keeps the worst-case table memory trivially small.
pub const MAX_OFFERS_LIMIT: usize = 1024;

/// Default [`StreamBrokerConfig::max_offers`] used by [`StreamBrokerConfig::new`].
pub const DEFAULT_MAX_OFFERS: usize = 32;

/// Hard upper bound on [`StreamBrokerConfig::max_offers_per_principal`].
///
/// Because [`StreamBrokerConfig::validate`] also requires the per-principal cap to be at most
/// half of `max_offers`, and `max_offers` is capped at [`MAX_OFFERS_LIMIT`], the largest
/// reachable value in practice is [`MAX_OFFERS_LIMIT`] `/ 2`.
pub const MAX_OFFERS_PER_PRINCIPAL_LIMIT: usize = 1024;

/// Default [`StreamBrokerConfig::max_offers_per_principal`] used by
/// [`StreamBrokerConfig::new`].
///
/// Four concurrent offers per requesting principal is enough for a viewer that opens a main
/// stream plus a few sub-streams, and small enough that one chatty principal cannot fill the
/// global table.
pub const DEFAULT_MAX_OFFERS_PER_PRINCIPAL: usize = 4;

/// Maximum accepted length of a proxy path this broker will join onto its origin.
///
/// The path is always `"/streams/"` plus a validated source id, so 128 bytes is generous.
pub const MAX_PROXY_PATH_LEN: usize = 128;

/// Path prefix of the `totem-media-proxy` stream route.
const STREAM_PATH_PREFIX: &str = "/streams/";

/// Configuration of a [`StreamBroker`].
///
/// Every field is validated by [`StreamBrokerConfig::validate`] before a broker is built, so
/// a broker never holds a configuration that could produce a URL on another origin or a
/// source id the proxy would refuse.
#[derive(Debug, Clone)]
pub struct StreamBrokerConfig {
    /// Origin of the `totem-media-proxy` server, for example `http://127.0.0.1:8080`.
    ///
    /// Must be `http` or `https`, must have a host, and must not embed credentials: the
    /// credential for a stream is the bearer, never the URL.
    pub proxy_base: Url,
    /// Source id registered with `totem-media-proxy`; must satisfy
    /// [`is_valid_source_id`].
    pub source_id: String,
    /// TTL used when a caller does not ask for one; at least
    /// [`MIN_OFFER_TTL_SECS`] and at most `max_ttl_secs`.
    pub default_ttl_secs: u64,
    /// Largest TTL any caller may obtain; between [`MIN_OFFER_TTL_SECS`] and
    /// [`MAX_OFFER_TTL_SECS`].
    pub max_ttl_secs: u64,
    /// Maximum number of outstanding offers across every principal; `1..=`[`MAX_OFFERS_LIMIT`].
    pub max_offers: usize,
    /// Maximum number of outstanding offers one requesting principal may hold;
    /// `1..=`[`MAX_OFFERS_PER_PRINCIPAL_LIMIT`] and at most half of `max_offers`.
    ///
    /// [`StreamBrokerConfig::validate`] requires `max_offers_per_principal * 2 <= max_offers`,
    /// so one principal can never hold the whole table and therefore can never lock every other
    /// principal out. A principal at its own cap is **refused** a new offer rather than having
    /// another principal's entry evicted.
    pub max_offers_per_principal: usize,
}

impl StreamBrokerConfig {
    /// Builds a configuration with the default TTLs ([`DEFAULT_OFFER_TTL_SECS`] and
    /// [`MAX_OFFER_TTL_SECS`]), [`DEFAULT_MAX_OFFERS`] outstanding offers in total and
    /// [`DEFAULT_MAX_OFFERS_PER_PRINCIPAL`] per requesting principal.
    ///
    /// Returns [`CameraError::InvalidConfig`] when `proxy_base` is not a credential-free
    /// `http(s)` origin or `source_id` is not a valid source id.
    pub fn new(proxy_base: Url, source_id: impl Into<String>) -> CameraResult<Self> {
        let config = Self {
            proxy_base,
            source_id: source_id.into(),
            default_ttl_secs: DEFAULT_OFFER_TTL_SECS,
            max_ttl_secs: MAX_OFFER_TTL_SECS,
            max_offers: DEFAULT_MAX_OFFERS,
            max_offers_per_principal: DEFAULT_MAX_OFFERS_PER_PRINCIPAL,
        };
        config.validate()?;
        Ok(config)
    }

    /// Replaces the default and maximum offer TTLs, validating both.
    ///
    /// `default_ttl_secs` must be at least [`MIN_OFFER_TTL_SECS`] and at most
    /// `max_ttl_secs`, which itself must not exceed [`MAX_OFFER_TTL_SECS`]. A TTL below the
    /// minimum would make an offer unusable in practice, so it is rejected rather than
    /// silently raised.
    pub fn with_ttl(self, default_ttl_secs: u64, max_ttl_secs: u64) -> CameraResult<Self> {
        let config = Self {
            proxy_base: self.proxy_base,
            source_id: self.source_id,
            default_ttl_secs,
            max_ttl_secs,
            max_offers: self.max_offers,
            max_offers_per_principal: self.max_offers_per_principal,
        };
        config.validate()?;
        Ok(config)
    }

    /// Replaces the global offer table capacity, validating it against [`MAX_OFFERS_LIMIT`].
    ///
    /// Only this field's own range is checked here; the relationship with
    /// [`StreamBrokerConfig::max_offers_per_principal`] is checked by
    /// [`StreamBrokerConfig::validate`], which [`StreamBroker::new`] always calls.
    pub fn with_max_offers(self, max_offers: usize) -> CameraResult<Self> {
        if max_offers == 0 || max_offers > MAX_OFFERS_LIMIT {
            return Err(CameraError::InvalidConfig(format!(
                "max_offers must be between 1 and {MAX_OFFERS_LIMIT}"
            )));
        }
        Ok(Self {
            proxy_base: self.proxy_base,
            source_id: self.source_id,
            default_ttl_secs: self.default_ttl_secs,
            max_ttl_secs: self.max_ttl_secs,
            max_offers,
            max_offers_per_principal: self.max_offers_per_principal,
        })
    }

    /// Replaces the per-requesting-principal offer cap, validating it against
    /// [`MAX_OFFERS_PER_PRINCIPAL_LIMIT`].
    ///
    /// Only this field's own range is checked here; the requirement that the cap is at most
    /// half of `max_offers` is checked by [`StreamBrokerConfig::validate`], which
    /// [`StreamBroker::new`] always calls.
    pub fn with_max_offers_per_principal(
        self,
        max_offers_per_principal: usize,
    ) -> CameraResult<Self> {
        if max_offers_per_principal == 0
            || max_offers_per_principal > MAX_OFFERS_PER_PRINCIPAL_LIMIT
        {
            return Err(CameraError::InvalidConfig(format!(
                "max_offers_per_principal must be between 1 and {MAX_OFFERS_PER_PRINCIPAL_LIMIT}"
            )));
        }
        Ok(Self {
            proxy_base: self.proxy_base,
            source_id: self.source_id,
            default_ttl_secs: self.default_ttl_secs,
            max_ttl_secs: self.max_ttl_secs,
            max_offers: self.max_offers,
            max_offers_per_principal,
        })
    }

    /// Validates every field.
    ///
    /// Besides the individual bounds, `max_offers_per_principal * 2 <= max_offers` is required:
    /// without it a single principal could hold the entire table and refuse every other
    /// principal, which is a denial of service rather than a quota.
    ///
    /// Error messages never echo the configured URL verbatim, because a misconfigured URL may
    /// carry a credential that must not reach a log line.
    pub fn validate(&self) -> CameraResult<()> {
        if !matches!(self.proxy_base.scheme(), "http" | "https") {
            return Err(CameraError::InvalidConfig(
                "proxy_base must use the http or https scheme".to_string(),
            ));
        }
        if self.proxy_base.host_str().is_none() {
            return Err(CameraError::InvalidConfig(
                "proxy_base must have a host".to_string(),
            ));
        }
        if !self.proxy_base.username().is_empty() || self.proxy_base.password().is_some() {
            return Err(CameraError::InvalidConfig(
                "proxy_base must not embed credentials".to_string(),
            ));
        }
        if self.proxy_base.query().is_some() || self.proxy_base.fragment().is_some() {
            return Err(CameraError::InvalidConfig(
                "proxy_base must not carry a query string or fragment".to_string(),
            ));
        }
        if !is_valid_source_id(&self.source_id) {
            return Err(CameraError::InvalidConfig(
                "source_id must be 1..=64 characters of [A-Za-z0-9_-]".to_string(),
            ));
        }
        if self.max_offers == 0 || self.max_offers > MAX_OFFERS_LIMIT {
            return Err(CameraError::InvalidConfig(format!(
                "max_offers must be between 1 and {MAX_OFFERS_LIMIT}"
            )));
        }
        if self.max_offers_per_principal == 0
            || self.max_offers_per_principal > MAX_OFFERS_PER_PRINCIPAL_LIMIT
        {
            return Err(CameraError::InvalidConfig(format!(
                "max_offers_per_principal must be between 1 and {MAX_OFFERS_PER_PRINCIPAL_LIMIT}"
            )));
        }
        if self.max_offers_per_principal.saturating_mul(2) > self.max_offers {
            return Err(CameraError::InvalidConfig(
                "max_offers_per_principal must be at most half of max_offers, so one principal can never fill the offer table"
                    .to_string(),
            ));
        }
        if self.max_ttl_secs < MIN_OFFER_TTL_SECS || self.max_ttl_secs > MAX_OFFER_TTL_SECS {
            return Err(CameraError::InvalidConfig(format!(
                "max_ttl_secs must be between {MIN_OFFER_TTL_SECS} and {MAX_OFFER_TTL_SECS}"
            )));
        }
        if self.default_ttl_secs < MIN_OFFER_TTL_SECS || self.default_ttl_secs > self.max_ttl_secs
        {
            return Err(CameraError::InvalidConfig(format!(
                "default_ttl_secs must be between {MIN_OFFER_TTL_SECS} and max_ttl_secs"
            )));
        }
        Ok(())
    }
}

/// One outstanding offer: the handle id plus the credential it stands for.
///
/// Private on purpose: this type is the only place a token lives, and its `Debug` never
/// renders the token, its signature or its bearer form.
struct OfferEntry {
    /// Fresh UUIDv7 handle id handed out in the offer payload.
    handle_id: Uuid,
    /// Principal that submitted the `camera.stream.request@1` this offer answers. Only this
    /// principal may redeem the handle.
    requester: PrincipalId,
    /// Proxy path this offer resolves to, always `"/streams/{source_id}"`.
    proxy_path: String,
    /// Expiry copied from the token, used for pruning and for the pre-verification cut-off.
    expires_at: DateTime<Utc>,
    /// The capability token itself; never emitted, never logged. It is always minted for the
    /// camera adapter's own principal, because the public mint API cannot mint for another
    /// principal.
    token: StreamCapabilityToken,
}

impl fmt::Debug for OfferEntry {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("OfferEntry")
            .field("handle_id", &self.handle_id)
            .field("requester", &self.requester)
            .field("proxy_path", &self.proxy_path)
            .field("expires_at", &self.expires_at)
            .field("grant_epoch", &self.token.grant_epoch.0)
            .field("token", &"[redacted]")
            .finish()
    }
}

/// A redeemed stream: the full proxy URL plus the bearer to present with it.
///
/// This type deliberately does **not** derive `Serialize` or `Deserialize`: it never crosses
/// the bus (invariant 10), and giving it a wire form would invite exactly the leak the broker
/// exists to prevent. Its `Debug` redacts the bearer.
#[derive(Clone, PartialEq)]
pub struct RedeemedStream {
    /// The handle id this stream was redeemed from.
    pub handle_id: Uuid,
    /// Full `totem-media-proxy` URL for this source; carries no credential.
    pub url: Url,
    /// Encoded [`StreamCapabilityToken`] for an `Authorization: Bearer` header.
    pub bearer: String,
    /// Moment the underlying token stops being accepted.
    pub expires_at: DateTime<Utc>,
    /// Grant epoch of the camera adapter's own principal the token was minted under; the proxy
    /// re-checks that principal's live `Receive` grant and epoch for the whole session.
    pub grant_epoch: u64,
}

impl fmt::Debug for RedeemedStream {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RedeemedStream")
            .field("handle_id", &self.handle_id)
            .field("url", &self.url)
            .field("bearer", &"[redacted]")
            .field("expires_at", &self.expires_at)
            .field("grant_epoch", &self.grant_epoch)
            .finish()
    }
}

/// Bounded in-process table of outstanding stream offers for one camera source.
///
/// Minting and redeeming are synchronous, in-memory operations: no I/O, no awaits, and no
/// bus traffic. The table is guarded by a [`parking_lot::Mutex`], which is never held across
/// an await point.
///
/// Every entry is bound to the principal that requested it, and the token inside it is bound
/// to the camera adapter's own principal and grant epoch. See the module documentation for
/// exactly what that enforces and what it does not.
pub struct StreamBroker {
    config: StreamBrokerConfig,
    entries: Mutex<VecDeque<OfferEntry>>,
}

impl fmt::Debug for StreamBroker {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("StreamBroker")
            .field("source_id", &self.config.source_id)
            .field(
                "proxy_origin",
                &self.config.proxy_base.origin().ascii_serialization(),
            )
            .field("capacity", &self.config.max_offers)
            .field("per_principal_capacity", &self.per_principal_cap())
            .field("offers", &self.entries.lock().len())
            .finish()
    }
}

impl StreamBroker {
    /// Validates `config` and builds an empty broker.
    pub fn new(config: StreamBrokerConfig) -> CameraResult<Self> {
        config.validate()?;
        Ok(Self {
            config,
            entries: Mutex::new(VecDeque::new()),
        })
    }

    /// Returns the `totem-media-proxy` source id this broker issues offers for.
    pub fn source_id(&self) -> &str {
        &self.config.source_id
    }

    /// Returns the configured `totem-media-proxy` origin.
    pub fn proxy_base(&self) -> &Url {
        &self.config.proxy_base
    }

    /// Returns the number of outstanding offers.
    pub fn len(&self) -> usize {
        self.entries.lock().len()
    }

    /// Returns `true` when no offer is outstanding.
    pub fn is_empty(&self) -> bool {
        self.entries.lock().is_empty()
    }

    /// Returns the effective per-principal cap: the configured value, which
    /// [`StreamBrokerConfig::validate`] already keeps at or below half the global cap.
    fn per_principal_cap(&self) -> usize {
        self.config
            .max_offers_per_principal
            .min(self.config.max_offers)
    }

    /// Mints a short-lived, grant-epoch-bound capability token for **this adapter's
    /// principal**, stores it under a fresh handle id bound to `requester`, and returns only
    /// the offer payload.
    ///
    /// The returned [`StreamOffer`] contains the handle id, the source id, the stream kind,
    /// the proxy path, the grant epoch and the expiry — never the token, its signature or a
    /// bearer. That is what may be emitted as `camera.stream.offer@1` (invariant 10).
    ///
    /// The token is scoped to `GrantTarget::Thing(thing_id)` and to the exact
    /// `media.stream@1` schema, so it can never be replayed against another camera or another
    /// schema. `requester` is the principal that submitted the `camera.stream.request@1`; only
    /// that principal may redeem the handle ([`StreamBroker::redeem`]).
    ///
    /// # Bounds
    ///
    /// Expired entries are pruned first. A principal that already holds
    /// [`StreamBrokerConfig::max_offers_per_principal`] outstanding offers is **refused** with
    /// [`CameraError::OfferLimit`]. When the global table is full, room is made by evicting the
    /// **globally oldest** entry belonging to a principal that currently holds more than its
    /// fair share (`max(1, max_offers / principals)`, counting `requester`); only when no
    /// principal is over its share is the newcomer refused. Neither refusal message carries an
    /// occupancy count.
    ///
    /// The token is minted for the camera adapter's principal, not for `requester`: the public
    /// [`AdapterContext::mint_stream_token`] API can only mint for the calling adapter. See the
    /// module documentation for what that means for a viewer's own grant revocation.
    pub fn mint_offer(
        &self,
        ctx: &AdapterContext,
        requester: &PrincipalId,
        thing_id: ThingId,
        kind: MediaStreamKind,
        requested_ttl_secs: Option<u64>,
    ) -> CameraResult<StreamOffer> {
        let requested = requested_ttl_secs.or(Some(self.config.default_ttl_secs));
        let ttl_secs = clamp_offer_ttl(requested, self.config.max_ttl_secs);

        let mut guard = self.entries.lock();
        let now = Utc::now();
        guard.retain(|existing| existing.expires_at > now);

        let per_principal = self.per_principal_cap();
        let held = held_by(&guard, requester);
        if held >= per_principal {
            return Err(CameraError::OfferLimit(format!(
                "the requesting principal already holds the maximum of {per_principal} outstanding stream offers"
            )));
        }

        // Global cap: evict the globally oldest entry of a principal that holds more than its
        // fair share, so a full table never locks a newcomer out. The loop is bounded by the
        // table capacity, so it always terminates.
        let mut evictions = 0usize;
        while guard.len() >= self.config.max_offers && evictions < MAX_OFFERS_LIMIT {
            let Some(position) = oldest_over_share_position(&guard, self.config.max_offers, requester)
            else {
                break;
            };
            guard.remove(position);
            evictions = evictions.saturating_add(1);
        }
        if guard.len() >= self.config.max_offers {
            return Err(CameraError::OfferLimit(
                "the offer table is full and no principal holds more than its fair share".to_string(),
            ));
        }

        let token = ctx
            .mint_stream_token(
                GrantTarget::Thing(thing_id),
                SchemaPattern::Exact(media_stream_schema_name()),
                ttl_secs,
            )
            .map_err(|err| {
                CameraError::TokenRejected(format!(
                    "could not mint a stream capability token for thing {thing_id}: {err}"
                ))
            })?;

        let handle_id = Uuid::now_v7();
        let offer = StreamOffer {
            handle_id,
            source_id: self.config.source_id.clone(),
            kind: kind.as_str().to_string(),
            proxy_path: format!("{STREAM_PATH_PREFIX}{}", self.config.source_id),
            grant_epoch: token.grant_epoch.0,
            expires_at: token.expires_at,
        };
        offer.validate()?;

        guard.push_back(OfferEntry {
            handle_id,
            requester: requester.clone(),
            proxy_path: offer.proxy_path.clone(),
            expires_at: offer.expires_at,
            token,
        });
        drop(guard);

        Ok(offer)
    }

    /// Redeems a handle in process, never on the bus.
    ///
    /// `redeemer` is **asserted by the caller**: this broker cannot authenticate it, so a
    /// gateway must pass the principal it authenticated and never one the caller merely
    /// claimed. A mismatch is refused with [`CameraError::TokenRejected`] and a message that
    /// names neither the handle nor any token; the entry is left in place so the rightful
    /// requester can still redeem it. Because a mismatch is distinguishable from an unknown
    /// handle, a caller that can guess handle ids can tell a live handle from a dead one — it
    /// can never redeem either.
    ///
    /// For the rightful requester the call re-verifies the HMAC signature, the TTL and the
    /// **live** grant epoch of the camera adapter's principal, so revoking any grant for that
    /// principal makes every outstanding offer unredeemable immediately (invariants 10 and
    /// 13). The entry is removed whether the redemption succeeds or fails: an offer is single
    /// use, and a rejected one can never become valid again because a failed verification means
    /// a bad signature, an expired TTL or an advanced epoch.
    ///
    /// The returned URL is joined onto the configured proxy origin and must keep that
    /// origin's scheme, host and port, otherwise the redemption is refused with
    /// [`CameraError::InvalidConfig`].
    ///
    /// No production code path in this crate calls this method; see the module documentation.
    pub fn redeem(
        &self,
        ctx: &AdapterContext,
        redeemer: &PrincipalId,
        handle_id: Uuid,
    ) -> CameraResult<RedeemedStream> {
        let mut guard = self.entries.lock();
        let Some(position) = guard.iter().position(|entry| entry.handle_id == handle_id) else {
            return Err(CameraError::UnknownOffer(handle_id.to_string()));
        };

        let (proxy_path, expires_at, grant_epoch, token) = {
            let Some(entry) = guard.get(position) else {
                return Err(CameraError::UnknownOffer(handle_id.to_string()));
            };
            if &entry.requester != redeemer {
                // Deliberately not consumed: the principal that requested the offer may still
                // redeem it. The message names neither the handle nor any token.
                return Err(CameraError::TokenRejected(
                    "this stream offer was not issued to the redeeming principal".to_string(),
                ));
            }
            (
                entry.proxy_path.clone(),
                entry.expires_at,
                entry.token.grant_epoch.0,
                entry.token.clone(),
            )
        };

        if Utc::now() >= expires_at {
            guard.remove(position);
            return Err(CameraError::UnknownOffer(handle_id.to_string()));
        }

        // The revocation cut-off for the camera adapter's own principal: revoking any grant
        // for it advances its GrantEpoch, and this call then fails even though the offer
        // itself is unexpired. A viewer's own grant is not re-checked here; see the module
        // documentation.
        if let Err(err) = ctx.verify_stream_token(&token) {
            guard.remove(position);
            return Err(CameraError::TokenRejected(format!(
                "stream capability token rejected: {err}"
            )));
        }

        let url = match self.resolve_proxy_url(&proxy_path) {
            Ok(url) => url,
            Err(err) => {
                guard.remove(position);
                return Err(err);
            }
        };

        let bearer = match token.encode_bearer() {
            Ok(bearer) => bearer,
            Err(err) => {
                guard.remove(position);
                return Err(CameraError::TokenRejected(format!(
                    "stream capability token could not be encoded: {err}"
                )));
            }
        };

        guard.remove(position);
        drop(guard);

        Ok(RedeemedStream {
            handle_id,
            url,
            bearer,
            expires_at,
            grant_epoch,
        })
    }

    /// Drops every entry whose expiry is at or before `now`, returning how many were removed.
    ///
    /// The work is bounded by the table capacity, so this is safe to call on a timer.
    pub fn prune_expired(&self, now: DateTime<Utc>) -> usize {
        let mut guard = self.entries.lock();
        let before = guard.len();
        guard.retain(|entry| entry.expires_at > now);
        before.saturating_sub(guard.len())
    }

    /// Validates `proxy_path` and joins it onto the configured proxy origin.
    fn resolve_proxy_url(&self, proxy_path: &str) -> CameraResult<Url> {
        validate_proxy_path(proxy_path)?;
        join_keeping_origin(&self.config.proxy_base, proxy_path)
    }
}

/// Counts how many outstanding offers `principal` currently holds.
fn held_by(entries: &VecDeque<OfferEntry>, principal: &PrincipalId) -> usize {
    entries
        .iter()
        .filter(|entry| &entry.requester == principal)
        .count()
}

/// Counts the distinct principals that currently hold at least one offer, plus `requester`
/// when it holds none.
///
/// The scan is bounded by the table capacity (at most [`MAX_OFFERS_LIMIT`] entries) and the
/// comparison list is bounded by the same number, so this never grows with input.
fn distinct_holders(entries: &VecDeque<OfferEntry>, requester: &PrincipalId) -> usize {
    let mut holders: Vec<&PrincipalId> = Vec::new();
    for entry in entries {
        if !holders.iter().any(|holder| **holder == entry.requester) {
            holders.push(&entry.requester);
        }
    }
    if !holders.iter().any(|holder| **holder == *requester) {
        holders.push(requester);
    }
    holders.len()
}

/// Returns the position of the globally oldest entry whose principal holds more than its fair
/// share, or `None` when nobody is over its share.
///
/// Entries are kept in insertion order, so the first match is the globally oldest one. A
/// principal's fair share is `max(1, max_offers / holders)` with `holders` counted by
/// [`distinct_holders`] (integer division, rounded down), so a newcomer that raises the holder
/// count shrinks every share and the heaviest holders give way first.
fn oldest_over_share_position(
    entries: &VecDeque<OfferEntry>,
    max_offers: usize,
    requester: &PrincipalId,
) -> Option<usize> {
    let holders = distinct_holders(entries, requester);
    let fair_share = max_offers.checked_div(holders).unwrap_or(1).max(1);
    entries
        .iter()
        .position(|entry| held_by(entries, &entry.requester) > fair_share)
}

/// Validates a proxy path before it is joined onto an origin.
///
/// Accepted: 1 to [`MAX_PROXY_PATH_LEN`] ASCII bytes, starting with `/`, made only of
/// `[A-Za-z0-9/_-]`. That allowlist alone makes an origin escape, a traversal, a query string
/// and a protocol-relative reference impossible; the explicit origin check in
/// [`join_keeping_origin`] is the second line of defence.
fn validate_proxy_path(proxy_path: &str) -> CameraResult<()> {
    if proxy_path.is_empty() || proxy_path.len() > MAX_PROXY_PATH_LEN || !proxy_path.is_ascii() {
        return Err(CameraError::InvalidConfig(format!(
            "proxy path must be 1..={MAX_PROXY_PATH_LEN} ASCII bytes"
        )));
    }
    if !proxy_path.starts_with('/') {
        return Err(CameraError::InvalidConfig(
            "proxy path must be absolute".to_string(),
        ));
    }
    if proxy_path
        .chars()
        .any(|c| !(c.is_ascii_alphanumeric() || matches!(c, '/' | '_' | '-')))
    {
        return Err(CameraError::InvalidConfig(
            "proxy path may only contain [A-Za-z0-9/_-]".to_string(),
        ));
    }
    Ok(())
}

/// Joins `proxy_path` onto `base` and refuses any result that leaves `base`'s origin.
///
/// Scheme, host and effective port must all be unchanged, so a path can never redirect a
/// client to another host. On failure the offending path is not echoed with the base URL,
/// because a base URL may be misconfigured with a credential.
fn join_keeping_origin(base: &Url, proxy_path: &str) -> CameraResult<Url> {
    let joined = base.join(proxy_path).map_err(|_| {
        CameraError::InvalidConfig("proxy path is not a valid relative URL".to_string())
    })?;
    let same_origin = joined.scheme() == base.scheme()
        && joined.host_str() == base.host_str()
        && joined.port_or_known_default() == base.port_or_known_default();
    if !same_origin {
        return Err(CameraError::InvalidConfig(
            "proxy path would leave the configured proxy origin".to_string(),
        ));
    }
    Ok(joined)
}

#[cfg(test)]
mod tests {
    use super::*;

    use std::sync::Arc;
    use std::time::Duration;

    use async_trait::async_trait;
    use tokio::sync::watch;
    use totem_adapter_sdk::TestHarness;
    use totem_adapter_sdk::totem_core::{
        Adapter, AdapterManifest, BusAction, CoreError, Grant, GrantEffect, Path, PathGlob,
        PrincipalId, PrincipalKind, SubscriberClass,
    };

    fn proxy_base() -> Url {
        Url::parse("http://127.0.0.1:8080").expect("documentation loopback URL parses")
    }

    fn config() -> StreamBrokerConfig {
        StreamBrokerConfig::new(proxy_base(), "camera_1").expect("default config is valid")
    }

    /// Principal that submits `camera.stream.request@1` in these tests.
    fn viewer() -> PrincipalId {
        PrincipalId::new("/principals/viewer_a").expect("principal path valid")
    }

    /// A different principal, used to prove a handle is not transferable.
    fn other_viewer() -> PrincipalId {
        PrincipalId::new("/principals/viewer_b").expect("principal path valid")
    }

    #[test]
    fn default_config_is_valid_and_documented() {
        let config = config();
        assert_eq!(config.default_ttl_secs, DEFAULT_OFFER_TTL_SECS);
        assert_eq!(config.max_ttl_secs, MAX_OFFER_TTL_SECS);
        assert_eq!(config.max_offers, DEFAULT_MAX_OFFERS);
        assert_eq!(
            config.max_offers_per_principal,
            DEFAULT_MAX_OFFERS_PER_PRINCIPAL
        );
        config.validate().expect("default config validates");
    }

    #[test]
    fn config_rejects_non_http_proxy_base() {
        let base = Url::parse("rtsp://127.0.0.1:8554").expect("url parses");
        let err = StreamBrokerConfig::new(base, "camera_1")
            .expect_err("rtsp base must be rejected");
        assert!(matches!(err, CameraError::InvalidConfig(_)));
    }

    #[test]
    fn config_rejects_embedded_credentials() {
        let base = Url::parse("http://user:secret@127.0.0.1:8080").expect("url parses");
        let err = StreamBrokerConfig::new(base, "camera_1")
            .expect_err("credentialed base must be rejected");
        assert!(matches!(err, CameraError::InvalidConfig(_)));
        assert!(!format!("{err:?}").contains("secret"));
        assert!(!err.to_string().contains("secret"));
    }

    #[test]
    fn config_rejects_invalid_source_id() {
        let long = "a".repeat(65);
        let mut bad_ids: Vec<&str> = vec!["", "camera 1", "camera/1", "../camera_1"];
        bad_ids.push(long.as_str());
        for bad in bad_ids {
            let err = StreamBrokerConfig::new(proxy_base(), bad)
                .expect_err("invalid source id must be rejected");
            assert!(matches!(err, CameraError::InvalidConfig(_)));
        }
        StreamBrokerConfig::new(proxy_base(), "camera_1").expect("valid source id accepted");
    }

    #[test]
    fn config_rejects_out_of_range_max_offers() {
        for bad in [0usize, MAX_OFFERS_LIMIT + 1] {
            let err = config()
                .with_max_offers(bad)
                .expect_err("out of range capacity must be rejected");
            assert!(matches!(err, CameraError::InvalidConfig(_)));
        }
        config()
            .with_max_offers(MAX_OFFERS_LIMIT)
            .expect("capacity at the limit accepted")
            .validate()
            .expect("the default per-principal cap still fits");
    }

    #[test]
    fn config_rejects_out_of_range_per_principal_cap() {
        for bad in [0usize, MAX_OFFERS_PER_PRINCIPAL_LIMIT + 1] {
            let err = config()
                .with_max_offers_per_principal(bad)
                .expect_err("out of range per-principal cap must be rejected");
            assert!(matches!(err, CameraError::InvalidConfig(_)));
        }
        // The largest reachable cap is half of the largest table, because a principal may never
        // hold more than half of it.
        let err = config()
            .with_max_offers_per_principal(MAX_OFFERS_PER_PRINCIPAL_LIMIT)
            .expect("the per-principal limit is inside its own range")
            .validate()
            .expect_err("it needs a table twice as large, which is refused");
        assert!(matches!(err, CameraError::InvalidConfig(_)));
        config()
            .with_max_offers(MAX_OFFERS_LIMIT)
            .expect("the largest table is valid")
            .with_max_offers_per_principal(MAX_OFFERS_LIMIT / 2)
            .expect("half of the largest table is inside its own range")
            .validate()
            .expect("half of the largest table is accepted");
    }

    #[test]
    fn config_rejects_a_per_principal_cap_above_half_the_table() {
        // This is the lock-out configuration: one principal could hold every slot.
        let lock_out = config()
            .with_max_offers(4)
            .expect("capacity of four is inside its own range")
            .with_max_offers_per_principal(3)
            .expect("a cap of three is inside its own range");
        let err = lock_out
            .validate()
            .expect_err("a per-principal cap above half the table must be rejected");
        assert!(matches!(err, CameraError::InvalidConfig(_)));
        assert!(!err.to_string().contains("127.0.0.1"));

        // The other direction is refused too: a table that is too small for the cap.
        let too_small = config()
            .with_max_offers(4)
            .expect("capacity of four is inside its own range")
            .with_max_offers_per_principal(8)
            .expect("a cap of eight is inside its own range");
        assert!(too_small.validate().is_err());
        assert!(
            StreamBroker::new(too_small).is_err(),
            "a broker must refuse a configuration its own validate() rejects"
        );

        config()
            .with_max_offers(4)
            .expect("capacity of four is inside its own range")
            .with_max_offers_per_principal(2)
            .expect("a cap of two is inside its own range")
            .validate()
            .expect("exactly half the table is accepted");
    }

    #[test]
    fn config_rejects_max_ttl_below_minimum() {
        let err = config()
            .with_ttl(MIN_OFFER_TTL_SECS, MIN_OFFER_TTL_SECS - 1)
            .expect_err("max ttl below the minimum must be rejected");
        assert!(matches!(err, CameraError::InvalidConfig(_)));

        let err = config()
            .with_ttl(MAX_OFFER_TTL_SECS + 1, MAX_OFFER_TTL_SECS)
            .expect_err("default ttl above max ttl must be rejected");
        assert!(matches!(err, CameraError::InvalidConfig(_)));

        config()
            .with_ttl(MIN_OFFER_TTL_SECS, MIN_OFFER_TTL_SECS)
            .expect("minimum ttl accepted");
    }

    #[test]
    fn proxy_path_allowlist_rejects_escapes() {
        for bad in [
            "",
            "streams/camera_1",
            "/streams/../secret",
            "//198.51.100.7/streams/camera_1",
            "/streams/camera_1?token=1",
            "/streams/camera_1#frag",
            "/streams/camera_1\n",
            "/streams/camera 1",
        ] {
            let err = validate_proxy_path(bad)
                .expect_err("path must be rejected");
            assert!(matches!(err, CameraError::InvalidConfig(_)));
        }
        validate_proxy_path("/streams/camera_1").expect("canonical path accepted");
        let long = format!("/streams/{}", "a".repeat(MAX_PROXY_PATH_LEN));
        assert!(validate_proxy_path(&long).is_err());
    }

    #[test]
    fn join_keeps_the_configured_origin() {
        let url = join_keeping_origin(&proxy_base(), "/streams/camera_1")
            .expect("canonical path joins");
        assert_eq!(url.as_str(), "http://127.0.0.1:8080/streams/camera_1");
        assert!(url.username().is_empty());
        assert!(url.password().is_none());
        assert!(url.query().is_none());
    }

    #[test]
    fn join_refuses_a_path_that_would_leave_the_origin() {
        for bad in [
            "//198.51.100.7/streams/camera_1",
            "http://198.51.100.7/streams/camera_1",
            "https://198.51.100.7/streams/camera_1",
        ] {
            let err = join_keeping_origin(&proxy_base(), bad)
                .expect_err("origin escape must be rejected");
            assert!(matches!(err, CameraError::InvalidConfig(_)));
        }
    }

    #[test]
    fn debug_redacts_tokens_and_bearers() {
        let token = StreamCapabilityToken {
            token_id: Uuid::now_v7(),
            principal: PrincipalId::new("/adapters/camera").expect("principal path valid"),
            grant_epoch: totem_adapter_sdk::totem_core::GrantEpoch(7),
            target: GrantTarget::Thing(ThingId::mint()),
            schema: SchemaPattern::Exact(media_stream_schema_name()),
            expires_at: Utc::now(),
            signature: "SIGNATURE-MUST-NEVER-APPEAR".to_string(),
        };
        let entry = OfferEntry {
            handle_id: Uuid::now_v7(),
            requester: viewer(),
            proxy_path: "/streams/camera_1".to_string(),
            expires_at: token.expires_at,
            token: token.clone(),
        };
        let rendered = format!("{entry:?}");
        assert!(rendered.contains("redacted"));
        assert!(!rendered.contains("SIGNATURE-MUST-NEVER-APPEAR"));

        let redeemed = RedeemedStream {
            handle_id: entry.handle_id,
            url: join_keeping_origin(&proxy_base(), "/streams/camera_1")
                .expect("canonical path joins"),
            bearer: "totem_cap_BEARER-MUST-NEVER-APPEAR".to_string(),
            expires_at: entry.expires_at,
            grant_epoch: 7,
        };
        let rendered = format!("{redeemed:?}");
        assert!(rendered.contains("redacted"));
        assert!(!rendered.contains("BEARER-MUST-NEVER-APPEAR"));
        assert!(rendered.contains("/streams/camera_1"));
    }

    #[test]
    fn broker_debug_reports_origin_capacity_and_count_only() {
        let broker = StreamBroker::new(config()).expect("broker builds");
        let rendered = format!("{broker:?}");
        assert!(rendered.contains("camera_1"));
        assert!(rendered.contains("127.0.0.1:8080"));
        assert!(rendered.contains("capacity"));
        assert!(rendered.contains("offers"));
        assert!(!rendered.contains("totem_cap"));
        assert!(broker.is_empty());
        assert_eq!(broker.source_id(), "camera_1");
        assert_eq!(broker.proxy_base().as_str(), "http://127.0.0.1:8080/");
    }

    /// Minimal adapter whose only job is to hand its [`AdapterContext`] to the test, which is
    /// the only public way to obtain one.
    struct ContextProbe {
        manifest: AdapterManifest,
        captured: Arc<Mutex<Option<AdapterContext>>>,
    }

    #[async_trait]
    impl Adapter for ContextProbe {
        fn manifest(&self) -> &AdapterManifest {
            &self.manifest
        }

        async fn run(
            &self,
            ctx: AdapterContext,
            mut shutdown: watch::Receiver<bool>,
        ) -> Result<(), CoreError> {
            {
                let mut slot = self.captured.lock();
                *slot = Some(ctx);
            }
            let _ = shutdown.changed().await;
            Ok(())
        }
    }

    async fn probe_context() -> (TestHarness, AdapterContext) {
        let harness = TestHarness::new();
        let captured: Arc<Mutex<Option<AdapterContext>>> = Arc::new(Mutex::new(None));
        let principal = PrincipalId::new("/adapters/camera").expect("principal path valid");
        let manifest = AdapterManifest {
            name: "camera".to_string(),
            version: "0.1.0".to_string(),
            principal: principal.clone(),
            principal_kind: PrincipalKind::Adapter,
            subscriber_class: SubscriberClass::Standard,
            owned_prefix: Path::new("/home/cameras/camera_1").expect("owned prefix valid"),
            is_policy_adapter: false,
            schemas_emitted: vec![media_stream_schema_name()],
            schemas_accepted: vec![media_stream_schema_name()],
            bus_grants: vec![Grant::new(
                principal,
                BusAction::Emit,
                GrantTarget::PathGlob(PathGlob::any()),
                SchemaPattern::Any,
                GrantEffect::Allow,
                PrincipalId::root(),
            )],
            sandbox: Vec::new(),
        };
        let probe = ContextProbe {
            manifest,
            captured: Arc::clone(&captured),
        };
        harness
            .mount_adapter(Arc::new(probe))
            .await
            .expect("probe adapter starts");
        let ctx = tokio::time::timeout(Duration::from_secs(5), async {
            loop {
                let maybe = captured.lock().clone();
                if let Some(ctx) = maybe {
                    return ctx;
                }
                tokio::time::sleep(Duration::from_millis(1)).await;
            }
        })
        .await
        .expect("probe adapter published its context within 5s");
        (harness, ctx)
    }

    #[tokio::test]
    async fn mint_then_redeem_yields_a_bearer_once() {
        let (_harness, ctx) = probe_context().await;
        let broker = StreamBroker::new(config()).expect("broker builds");
        let thing_id = ThingId::mint();
        let requester = viewer();

        let offer = broker
            .mint_offer(&ctx, &requester, thing_id, MediaStreamKind::Mjpeg, None)
            .expect("offer mints");
        assert_eq!(offer.source_id, "camera_1");
        assert_eq!(offer.kind, "mjpeg");
        assert_eq!(offer.proxy_path, "/streams/camera_1");
        assert_eq!(broker.len(), 1);

        let redeemed = broker
            .redeem(&ctx, &requester, offer.handle_id)
            .expect("offer redeems");
        assert_eq!(redeemed.handle_id, offer.handle_id);
        assert_eq!(redeemed.url.as_str(), "http://127.0.0.1:8080/streams/camera_1");
        assert!(redeemed.bearer.starts_with("totem_cap_"));
        assert_eq!(redeemed.expires_at, offer.expires_at);
        assert_eq!(redeemed.grant_epoch, offer.grant_epoch);
        assert!(redeemed.url.query().is_none());
        assert!(broker.is_empty());

        let second = broker
            .redeem(&ctx, &requester, offer.handle_id)
            .expect_err("an offer is single use");
        assert!(matches!(second, CameraError::UnknownOffer(_)));

        let unknown = broker
            .redeem(&ctx, &requester, Uuid::now_v7())
            .expect_err("unknown handle is refused");
        assert!(matches!(unknown, CameraError::UnknownOffer(_)));
    }

    #[tokio::test]
    async fn a_handle_is_redeemable_only_by_the_principal_that_requested_it() {
        let (_harness, ctx) = probe_context().await;
        let broker = StreamBroker::new(config()).expect("broker builds");
        let thing_id = ThingId::mint();
        let requester = viewer();
        let impostor = other_viewer();

        let offer = broker
            .mint_offer(&ctx, &requester, thing_id, MediaStreamKind::Mjpeg, None)
            .expect("offer mints");

        let err = broker
            .redeem(&ctx, &impostor, offer.handle_id)
            .expect_err("a different principal must not redeem a handle it did not request");
        assert!(
            matches!(err, CameraError::TokenRejected(_)),
            "a mismatch must be a typed rejection, got {err:?}"
        );
        let rendered = format!("{err} {err:?}");
        assert!(
            !rendered.contains(&offer.handle_id.to_string()),
            "the refusal must not name the handle, got {rendered}"
        );
        assert!(
            !rendered.contains("totem_cap_"),
            "the refusal must not name a token, got {rendered}"
        );
        assert_eq!(
            broker.len(),
            1,
            "a refused redemption must not consume the offer: the requester may still redeem it"
        );

        broker
            .redeem(&ctx, &requester, offer.handle_id)
            .expect("the requesting principal still redeems its own handle");
        assert!(broker.is_empty());
    }

    #[tokio::test]
    async fn revoking_the_camera_adapters_own_grants_makes_an_outstanding_offer_unredeemable() {
        let (harness, ctx) = probe_context().await;
        let broker = StreamBroker::new(config()).expect("broker builds");
        let thing_id = ThingId::mint();
        let requester = viewer();

        let offer = broker
            .mint_offer(&ctx, &requester, thing_id, MediaStreamKind::Hls, Some(120))
            .expect("offer mints");
        assert!(offer.expires_at > Utc::now());

        // This covers the CAMERA ADAPTER's own grant epoch, which is the principal the token
        // inside the offer is bound to. A viewer's own grant revocation is not re-checked
        // here; it takes effect at the viewer's next camera.stream.request@1.
        harness
            .bus()
            .grants()
            .revoke_all_for_principal(ctx.principal(), &PrincipalId::root())
            .expect("revocation succeeds");

        let err = broker
            .redeem(&ctx, &requester, offer.handle_id)
            .expect_err("revoked offer must not redeem");
        assert!(matches!(err, CameraError::TokenRejected(_)));
        assert!(!format!("{err:?}").contains("totem_cap_"));
        assert!(broker.is_empty());
    }

    #[tokio::test]
    async fn prune_expired_drops_dead_offers() {
        let (_harness, ctx) = probe_context().await;
        let broker = StreamBroker::new(config()).expect("broker builds");
        let thing_id = ThingId::mint();
        let requester = viewer();

        broker
            .mint_offer(&ctx, &requester, thing_id, MediaStreamKind::HttpChunked, None)
            .expect("first offer mints");
        broker
            .mint_offer(&ctx, &requester, thing_id, MediaStreamKind::HttpChunked, None)
            .expect("second offer mints");
        assert_eq!(broker.len(), 2);

        assert_eq!(broker.prune_expired(Utc::now()), 0);
        let future = Utc::now() + chrono::Duration::seconds(3_600);
        assert_eq!(broker.prune_expired(future), 2);
        assert!(broker.is_empty());
    }

    #[tokio::test]
    async fn a_principal_at_its_offer_cap_is_refused_instead_of_evicting_another_principal() {
        let (_harness, ctx) = probe_context().await;
        let broker = StreamBroker::new(
            config()
                .with_max_offers(4)
                .expect("capacity of four is valid")
                .with_max_offers_per_principal(2)
                .expect("a per-principal cap of two is half the table"),
        )
        .expect("broker builds");
        let thing_id = ThingId::mint();
        let first_principal = viewer();
        let second_principal = other_viewer();

        let first = broker
            .mint_offer(&ctx, &first_principal, thing_id, MediaStreamKind::Mjpeg, None)
            .expect("first offer mints");
        let second = broker
            .mint_offer(&ctx, &first_principal, thing_id, MediaStreamKind::Mjpeg, None)
            .expect("second offer mints");
        let other_first = broker
            .mint_offer(&ctx, &second_principal, thing_id, MediaStreamKind::Mjpeg, None)
            .expect("the other principal's offer mints");
        assert_eq!(broker.len(), 3);

        // The first principal is at its per-principal cap: refused, and nothing is evicted.
        let refused = broker
            .mint_offer(&ctx, &first_principal, thing_id, MediaStreamKind::Mjpeg, None)
            .expect_err("a principal at its cap must be refused");
        assert!(matches!(refused, CameraError::OfferLimit(_)));
        assert_eq!(broker.len(), 3, "no entry may be evicted by a refusal");

        // Both of the first principal's offers are untouched by that refusal.
        broker
            .redeem(&ctx, &first_principal, first.handle_id)
            .expect("the first principal's oldest offer was never evicted");
        broker
            .redeem(&ctx, &first_principal, second.handle_id)
            .expect("the first principal's newest offer was never evicted");
        broker
            .redeem(&ctx, &second_principal, other_first.handle_id)
            .expect("the second principal's offer still redeems");
        assert!(broker.is_empty());
    }

    #[tokio::test]
    async fn one_principal_cannot_lock_another_principal_out() {
        let (_harness, ctx) = probe_context().await;
        let broker = StreamBroker::new(
            config()
                .with_max_offers(4)
                .expect("capacity of four is valid")
                .with_max_offers_per_principal(2)
                .expect("a per-principal cap of two is half the table"),
        )
        .expect("broker builds");
        let thing_id = ThingId::mint();
        let greedy = viewer();
        let newcomer = other_viewer();

        // The greedy principal takes every slot its own cap allows and keeps renewing them.
        for _ in 0..2 {
            broker
                .mint_offer(&ctx, &greedy, thing_id, MediaStreamKind::Mjpeg, Some(300))
                .expect("the greedy principal fills its own cap");
        }
        assert_eq!(broker.len(), 2);
        assert!(
            broker
                .mint_offer(&ctx, &greedy, thing_id, MediaStreamKind::Mjpeg, Some(300))
                .is_err(),
            "the greedy principal is at its own cap"
        );

        // A different principal is still served: the table is not full, and even when it is,
        // the greedy principal can never hold more than half of it.
        let offer = broker
            .mint_offer(&ctx, &newcomer, thing_id, MediaStreamKind::Mjpeg, None)
            .expect("another principal must still be able to obtain an offer");
        assert_eq!(broker.len(), 3);
        broker
            .redeem(&ctx, &newcomer, offer.handle_id)
            .expect("the newcomer's offer redeems");
    }

    #[tokio::test]
    async fn a_full_table_evicts_the_globally_oldest_over_share_entry_for_a_newcomer() {
        let (_harness, ctx) = probe_context().await;
        let broker = StreamBroker::new(
            config()
                .with_max_offers(4)
                .expect("capacity of four is valid")
                .with_max_offers_per_principal(2)
                .expect("a per-principal cap of two is half the table"),
        )
        .expect("broker builds");
        let thing_id = ThingId::mint();
        let first_principal = viewer();
        let second_principal = other_viewer();
        let third_principal =
            PrincipalId::new("/principals/viewer_c").expect("principal path valid");

        let oldest = broker
            .mint_offer(&ctx, &first_principal, thing_id, MediaStreamKind::Mjpeg, None)
            .expect("first offer mints");
        let second = broker
            .mint_offer(&ctx, &first_principal, thing_id, MediaStreamKind::Mjpeg, None)
            .expect("second offer mints");
        let other_first = broker
            .mint_offer(&ctx, &second_principal, thing_id, MediaStreamKind::Mjpeg, None)
            .expect("third offer mints");
        let other_second = broker
            .mint_offer(&ctx, &second_principal, thing_id, MediaStreamKind::Mjpeg, None)
            .expect("fourth offer mints");
        assert_eq!(broker.len(), 4, "the table is full");

        // A third principal arrives: with three holders the fair share is one offer each, so the
        // globally oldest entry of an over-share principal (the first principal's oldest) goes.
        let newcomer = broker
            .mint_offer(&ctx, &third_principal, thing_id, MediaStreamKind::Mjpeg, None)
            .expect("a newcomer must not be locked out of a full table");
        assert_eq!(broker.len(), 4);

        let evicted = broker
            .redeem(&ctx, &first_principal, oldest.handle_id)
            .expect_err("the globally oldest over-share entry was evicted");
        assert!(matches!(evicted, CameraError::UnknownOffer(_)));
        broker
            .redeem(&ctx, &first_principal, second.handle_id)
            .expect("the first principal's newer offer survives");
        broker
            .redeem(&ctx, &second_principal, other_first.handle_id)
            .expect("the second principal's older offer survives");
        broker
            .redeem(&ctx, &second_principal, other_second.handle_id)
            .expect("the second principal's newer offer survives");
        broker
            .redeem(&ctx, &third_principal, newcomer.handle_id)
            .expect("the newcomer's offer redeems");
        assert!(broker.is_empty());
    }

    #[tokio::test]
    async fn a_refusal_never_reports_occupancy() {
        let (_harness, ctx) = probe_context().await;
        let broker = StreamBroker::new(
            config()
                .with_max_offers(2)
                .expect("capacity of two is valid")
                .with_max_offers_per_principal(1)
                .expect("a per-principal cap of one is half the table"),
        )
        .expect("broker builds");
        let thing_id = ThingId::mint();
        let first_principal = viewer();
        let second_principal = other_viewer();

        broker
            .mint_offer(&ctx, &first_principal, thing_id, MediaStreamKind::Mjpeg, None)
            .expect("first offer mints");
        broker
            .mint_offer(&ctx, &second_principal, thing_id, MediaStreamKind::Mjpeg, None)
            .expect("second offer mints");

        // Every principal is at its own cap of one, so nobody is over its fair share and the
        // third principal is refused — without being told how full the table is.
        let third_principal =
            PrincipalId::new("/principals/viewer_c").expect("principal path valid");
        let refused = broker
            .mint_offer(&ctx, &third_principal, thing_id, MediaStreamKind::Mjpeg, None)
            .expect_err("a full table with nobody over its share must refuse");
        assert!(matches!(refused, CameraError::OfferLimit(_)));
        let rendered = refused.to_string();
        assert!(
            !rendered.contains('2') && !rendered.contains(" of "),
            "the refusal must not report an occupancy count, got {rendered}"
        );
        assert_eq!(broker.len(), 2, "a refusal must not evict anything");
    }
}
