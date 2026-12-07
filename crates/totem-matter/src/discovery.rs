//! DNS-SD records for Matter (Matter Core Specification 4.3): the TXT record of a
//! commissionable node (`_matterc._udp`) and the instance name of an operational node
//! (`_matter._tcp`).
//!
//! The parsers take strings an mDNS decoder has already produced (for example
//! `totem-adapter-discovery`'s TXT map) and return typed values. Keys are matched without
//! regard to ASCII case and, as RFC 6763 says, only the first occurrence of a key counts.
//! A malformed value for a key this module knows is an error rather than silently dropped.

use core::fmt;
use core::str::FromStr;

use crate::ids::{CompressedFabricId, IdError, NodeId, ProductId, VendorId};
use crate::mrp::{ActiveThreshold, MrpInterval};
use crate::onboarding::Discriminator;
use crate::wire::parse_decimal_u32;

/// Why a TXT record or instance name is malformed.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum DiscoveryError {
    /// The required `D` key is missing.
    #[error("TXT record has no D (discriminator) key")]
    MissingDiscriminator,
    /// A known key's value is malformed or out of range.
    #[error("TXT key {0} has a malformed value")]
    InvalidValue(&'static str),
    /// More TXT entries than any real advertisement carries.
    #[error("TXT record has more than {0} entries")]
    TooManyEntries(usize),
    /// An operational instance name that is not `<16 hex>-<16 hex>`.
    #[error("operational instance name is not <compressed fabric id>-<node id>")]
    MalformedInstanceName,
    /// The node id part is not an operational node id.
    #[error(transparent)]
    Id(#[from] IdError),
}

/// The most TXT entries accepted from one record.
pub const MAX_TXT_ENTRIES: usize = 64;
/// The longest device name (`DN`) in bytes.
pub const MAX_DEVICE_NAME_BYTES: usize = 32;

/// The `CM` key: whether and how the node is in commissioning mode.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum CommissioningMode {
    /// Not in commissioning mode (`CM=0`, or the key absent).
    Disabled,
    /// Basic commissioning: the device's own passcode (`CM=1`).
    Basic,
    /// Enhanced commissioning: a window opened by an administrator (`CM=2`).
    Enhanced,
}

/// The `VP` key: vendor id, optionally with product id.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct VendorProduct {
    /// Vendor id.
    pub vendor_id: VendorId,
    /// Product id, when given.
    pub product_id: Option<ProductId>,
}

/// A device name (`DN`): UTF-8, at most 32 bytes, with no control characters and no
/// bidirectional formatting characters (which could make a name display as another).
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct DeviceName(String);

impl DeviceName {
    /// Parses a device name.
    pub fn new(text: &str) -> Option<Self> {
        let forbidden = |c: char| c.is_control() || is_bidi_format(c);
        (text.len() <= MAX_DEVICE_NAME_BYTES && !text.chars().any(forbidden))
            .then(|| DeviceName(text.to_owned()))
    }

    /// The name.
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

/// Unicode bidirectional marks, embeddings, overrides and isolates.
fn is_bidi_format(c: char) -> bool {
    matches!(
        c,
        '\u{061C}' | '\u{200E}' | '\u{200F}' | '\u{202A}'..='\u{202E}' | '\u{2066}'..='\u{2069}'
    )
}

/// MRP timing a node advertises (`SII`, `SAI`, `SAT`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct AdvertisedMrp {
    /// `SII`.
    pub idle_interval: Option<MrpInterval>,
    /// `SAI`.
    pub active_interval: Option<MrpInterval>,
    /// `SAT`.
    pub active_threshold: Option<ActiveThreshold>,
}

/// A parsed `_matterc._udp` TXT record.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CommissionableTxt {
    /// `D`: the full discriminator.
    pub discriminator: Discriminator,
    /// `CM`.
    pub commissioning_mode: CommissioningMode,
    /// `VP`.
    pub vendor_product: Option<VendorProduct>,
    /// `DT`: primary device type.
    pub device_type: Option<u32>,
    /// `DN`: device name.
    pub device_name: Option<DeviceName>,
    /// `PH`: pairing hint bitmap.
    pub pairing_hint: Option<u32>,
    /// `SII`, `SAI`, `SAT`.
    pub mrp: AdvertisedMrp,
}

fn lookup<'a>(entries: &[(&'a str, &'a str)], key: &str) -> Option<&'a str> {
    entries
        .iter()
        .find(|(k, _)| k.eq_ignore_ascii_case(key))
        .map(|(_, v)| *v)
}

fn decimal(entries: &[(&str, &str)], key: &'static str) -> Result<Option<u32>, DiscoveryError> {
    lookup(entries, key)
        .map(|v| parse_decimal_u32(v).ok_or(DiscoveryError::InvalidValue(key)))
        .transpose()
}

fn interval(
    entries: &[(&str, &str)],
    key: &'static str,
) -> Result<Option<MrpInterval>, DiscoveryError> {
    decimal(entries, key)?
        .map(|v| MrpInterval::from_millis(v).ok_or(DiscoveryError::InvalidValue(key)))
        .transpose()
}

impl CommissionableTxt {
    /// Parses TXT `key=value` pairs.
    pub fn parse<'a, I>(entries: I) -> Result<Self, DiscoveryError>
    where
        I: IntoIterator<Item = (&'a str, &'a str)>,
    {
        let mut collected: Vec<(&'a str, &'a str)> = Vec::new();
        for entry in entries {
            if collected.len() >= MAX_TXT_ENTRIES {
                return Err(DiscoveryError::TooManyEntries(MAX_TXT_ENTRIES));
            }
            collected.push(entry);
        }
        let entries = collected.as_slice();

        let d = decimal(entries, "D")?.ok_or(DiscoveryError::MissingDiscriminator)?;
        let discriminator = u16::try_from(d)
            .ok()
            .and_then(|d| Discriminator::new(d).ok())
            .ok_or(DiscoveryError::InvalidValue("D"))?;

        let commissioning_mode = match decimal(entries, "CM")? {
            None | Some(0) => CommissioningMode::Disabled,
            Some(1) => CommissioningMode::Basic,
            Some(2) => CommissioningMode::Enhanced,
            Some(_) => return Err(DiscoveryError::InvalidValue("CM")),
        };

        let vendor_product = lookup(entries, "VP")
            .map(|vp| -> Result<VendorProduct, DiscoveryError> {
                let bad = DiscoveryError::InvalidValue("VP");
                let (vendor, product) = match vp.split_once('+') {
                    Some((v, p)) => (v, Some(p)),
                    None => (vp, None),
                };
                let vendor = parse_decimal_u32(vendor)
                    .and_then(|v| u16::try_from(v).ok())
                    .ok_or(bad.clone())?;
                let product = product
                    .map(|p| {
                        parse_decimal_u32(p)
                            .and_then(|p| u16::try_from(p).ok())
                            .ok_or(bad.clone())
                    })
                    .transpose()?;
                Ok(VendorProduct {
                    vendor_id: VendorId::new(vendor),
                    product_id: product.map(ProductId::new),
                })
            })
            .transpose()?;

        let device_name = lookup(entries, "DN")
            .map(|n| DeviceName::new(n).ok_or(DiscoveryError::InvalidValue("DN")))
            .transpose()?;

        let active_threshold = decimal(entries, "SAT")?
            .map(|v| {
                u16::try_from(v)
                    .map(ActiveThreshold::from_millis)
                    .map_err(|_| DiscoveryError::InvalidValue("SAT"))
            })
            .transpose()?;

        Ok(CommissionableTxt {
            discriminator,
            commissioning_mode,
            vendor_product,
            device_type: decimal(entries, "DT")?,
            device_name,
            pairing_hint: decimal(entries, "PH")?,
            mrp: AdvertisedMrp {
                idle_interval: interval(entries, "SII")?,
                active_interval: interval(entries, "SAI")?,
                active_threshold,
            },
        })
    }

    /// Parses raw TXT strings as they appear on the wire (`key=value` bytes). Entries that
    /// are not UTF-8 or have no `=` are ignored, as a boolean attribute or garbage would be.
    pub fn parse_raw<'a, I>(strings: I) -> Result<Self, DiscoveryError>
    where
        I: IntoIterator<Item = &'a [u8]>,
    {
        let mut pairs = Vec::new();
        for raw in strings {
            if pairs.len() >= MAX_TXT_ENTRIES {
                return Err(DiscoveryError::TooManyEntries(MAX_TXT_ENTRIES));
            }
            if let Some(pair) = core::str::from_utf8(raw)
                .ok()
                .and_then(|s| s.split_once('='))
            {
                pairs.push(pair);
            }
        }
        Self::parse(pairs)
    }
}

/// A `_matter._tcp` instance name: `<compressed fabric id>-<node id>`, each 16 hex digits.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct OperationalInstance {
    /// The fabric the node is on.
    pub compressed_fabric_id: CompressedFabricId,
    /// The node's operational id.
    pub node_id: NodeId,
}

/// The operational service type.
pub const OPERATIONAL_SERVICE: &str = "_matter._tcp";

impl OperationalInstance {
    /// Parses an instance label (no service suffix). Either hex case is accepted.
    pub fn parse(label: &str) -> Result<Self, DiscoveryError> {
        if label.len() != 33 {
            return Err(DiscoveryError::MalformedInstanceName);
        }
        let (fabric, node) = label
            .split_once('-')
            .ok_or(DiscoveryError::MalformedInstanceName)?;
        let compressed_fabric_id = CompressedFabricId::from_str(fabric)
            .map_err(|_| DiscoveryError::MalformedInstanceName)?;
        let node_id = NodeId::from_str(node).map_err(|e| match e {
            IdError::MalformedHex => DiscoveryError::MalformedInstanceName,
            other => DiscoveryError::Id(other),
        })?;
        Ok(OperationalInstance {
            compressed_fabric_id,
            node_id,
        })
    }

    /// Parses a full instance name such as
    /// `2906C908D115D362-8FC7772401CD0696._matter._tcp.local.`.
    pub fn parse_fqdn(name: &str) -> Result<Self, DiscoveryError> {
        let (label, service) = name
            .split_once('.')
            .ok_or(DiscoveryError::MalformedInstanceName)?;
        let service = service.trim_end_matches('.');
        let service = service.strip_suffix(".local").unwrap_or(service);
        if !service.eq_ignore_ascii_case(OPERATIONAL_SERVICE) {
            return Err(DiscoveryError::MalformedInstanceName);
        }
        Self::parse(label)
    }
}

impl fmt::Display for OperationalInstance {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}-{}", self.compressed_fabric_id, self.node_id)
    }
}

impl FromStr for OperationalInstance {
    type Err = DiscoveryError;

    fn from_str(label: &str) -> Result<Self, Self::Err> {
        OperationalInstance::parse(label)
    }
}
