//! Clean-room RFC 1035 / RFC 6762 / RFC 6763 mDNS & DNS-SD wire-format parser and encoder.
//!
//! Parses binary DNS response packets (PTR, SRV, TXT, A, AAAA records, including
//! pointer compression with strict cycle protection) into normalized [`MdnsServiceRecord`]s.

use std::collections::BTreeMap;
use std::net::{Ipv4Addr, Ipv6Addr};
use std::time::Instant;

use thiserror::Error;

pub const TYPE_A: u16 = 1;
const TYPE_PTR: u16 = 12;
pub const TYPE_TXT: u16 = 16;
pub const TYPE_AAAA: u16 = 28;
pub const TYPE_SRV: u16 = 33;

const CLASS_IN: u16 = 1;
const CLASS_QU_BIT: u16 = 0x8000;

const MAX_COMPRESSION_JUMPS: usize = 32;

/// Legacy service list for explicit callers. Active browsing uses the discovery catalog.
pub const DEFAULT_MDNS_BROWSE_SERVICES: &[&str] = &[
    "_hue._tcp.local",
    "_hap._tcp.local",
    "_lutron._tcp.local",
    "_esphomelib._tcp.local",
    "_home-assistant._tcp.local",
    "_mqtt._tcp.local",
    "_wled._tcp.local",
    "_matterc._udp.local",
    "_googlecast._tcp.local",
];

/// Errors returned when decoding malformed mDNS packets.
#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum MdnsParseError {
    #[error("mDNS packet too short (need at least 12 bytes, got {0})")]
    TruncatedHeader(usize),
    #[error("truncated DNS section or record at offset {0}")]
    TruncatedPacket(usize),
    #[error("DNS label or name exceeds the wire length limit")]
    InvalidName,
    #[error("DNS name compression pointer loop or excessive depth")]
    CompressionLoop,
    #[error("DNS name compression pointer out of bounds: {0}")]
    InvalidPointer(usize),
}

/// Correlated DNS-SD service record extracted from a single mDNS packet.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MdnsServiceRecord {
    /// Service type, e.g. `_hap._tcp.local`.
    pub service_type: String,
    /// Full service instance name, e.g. `Living Room._hap._tcp.local`.
    pub instance_name: String,
    /// Target host name from SRV record, e.g. `living-room.local`.
    pub host: Option<String>,
    /// Service port from SRV record.
    pub port: Option<u16>,
    /// IPv4 / IPv6 addresses resolved from A / AAAA records for `host`.
    pub addresses: Vec<String>,
    /// Key-value properties decoded from TXT record.
    pub txt: BTreeMap<String, String>,
    /// Longest service record TTL in seconds (`0` indicates an RFC 6762 goodbye packet).
    pub ttl_secs: u32,
}

/// An address can be renewed or withdrawn without changing the service lease.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AddressLease {
    Withdraw,
    Renew(std::num::NonZeroU32),
}

impl From<u32> for AddressLease {
    fn from(ttl: u32) -> Self {
        std::num::NonZeroU32::new(ttl).map_or(Self::Withdraw, Self::Renew)
    }
}

pub(crate) struct MdnsPacket {
    pub services: Vec<MdnsServiceRecord>,
    pub addresses: BTreeMap<String, BTreeMap<String, AddressLease>>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum RecordData {
    Ptr(String),
    Srv {
        port: u16,
        target: String,
    },
    Txt(BTreeMap<String, String>),
    A(Ipv4Addr),
    Aaaa(Ipv6Addr),
    Other,
}

#[derive(Debug, Clone)]
struct RawRecord {
    name: String,
    ttl: u32,
    data: RecordData,
}

/// Parses an RFC 6762/6763 binary mDNS packet into correlated [`MdnsServiceRecord`]s.
///
/// Queries (QR bit = 0) yield an empty `Vec`.
pub fn parse_mdns_packet(packet: &[u8]) -> Result<Vec<MdnsServiceRecord>, MdnsParseError> {
    Ok(MdnsPacket::parse(packet)?.services)
}

impl MdnsPacket {
    pub fn parse(packet: &[u8]) -> Result<Self, MdnsParseError> {
        Ok(correlate_records(&parse_records(packet)?))
    }
}

impl RawRecord {
    fn same_key(&self, other: &Self) -> bool {
        self.name.eq_ignore_ascii_case(&other.name)
            && match (&self.data, &other.data) {
                (RecordData::Ptr(a), RecordData::Ptr(b)) => a.eq_ignore_ascii_case(b),
                (RecordData::Srv { .. }, RecordData::Srv { .. })
                | (RecordData::Txt(_), RecordData::Txt(_)) => true,
                (a, b) => a == b,
            }
    }

    fn instance(&self) -> Option<&str> {
        match &self.data {
            RecordData::Ptr(instance) if !is_ignored_ptr_service(&self.name) => Some(instance),
            RecordData::Srv { .. } | RecordData::Txt(_) => Some(&self.name),
            _ => None,
        }
    }
}

/// DNS-SD answers for one short browse on one link. A, AAAA and TXT answers
/// can arrive separately from the PTR and SRV that give them meaning.
#[derive(Default)]
pub struct MdnsAnswers(Vec<(Instant, RawRecord)>);

impl MdnsAnswers {
    pub fn ingest(&mut self, packet: &[u8]) -> Result<(), MdnsParseError> {
        let now = Instant::now();
        let mut records = parse_records(packet)?;
        // A live additional SRV in the same response cannot resurrect a PTR goodbye.
        records.sort_by_key(|record| record.ttl == 0);
        for mut record in records {
            if matches!(record.data, RecordData::Other) {
                continue;
            }
            // A subtype browse returns the same full service instance as a base browse.
            if let RecordData::Ptr(instance) = &record.data {
                if let Some((_, service)) = record.name.to_ascii_lowercase().split_once("._sub.") {
                    if instance.to_ascii_lowercase().ends_with(&format!(".{service}")) {
                        record.name = service.to_owned();
                    }
                }
            }
            // A PTR goodbye must also suppress the SRV-only fallback for that
            // instance. Address and TXT goodbyes remove just their own record.
            let withdrawn = match record.data {
                RecordData::Ptr(_) | RecordData::Srv { .. } if record.ttl == 0 => record.instance(),
                _ => None,
            };
            self.0.retain(|(received, old)| {
                now.duration_since(*received).as_secs() < u64::from(old.ttl)
                    && !record.same_key(old)
                    && !withdrawn
                        .zip(old.instance())
                        .is_some_and(|(a, b)| a.eq_ignore_ascii_case(b))
            });
            if record.ttl > 0 && self.0.len() < 256 {
                self.0.push((now, record));
            }
        }
        Ok(())
    }

    pub fn services(&self) -> Vec<MdnsServiceRecord> {
        let now = Instant::now();
        let live: Vec<_> = self
            .0
            .iter()
            .filter_map(|(received, record)| {
                let elapsed = u32::try_from(now.duration_since(*received).as_secs()).ok()?;
                let ttl = record.ttl.saturating_sub(elapsed);
                (ttl > 0).then(|| RawRecord {
                    ttl,
                    ..record.clone()
                })
            })
            .collect();
        correlate_records(&live).services
    }
}

fn parse_records(packet: &[u8]) -> Result<Vec<RawRecord>, MdnsParseError> {
    if packet.len() < 12 {
        return Err(MdnsParseError::TruncatedHeader(packet.len()));
    }

    let flags = u16::from_be_bytes([packet[2], packet[3]]);
    let is_response = (flags & 0x8000) != 0;
    if !is_response {
        return Ok(Vec::new());
    }

    let qdcount = u16::from_be_bytes([packet[4], packet[5]]) as usize;
    let ancount = u16::from_be_bytes([packet[6], packet[7]]) as usize;
    let nscount = u16::from_be_bytes([packet[8], packet[9]]) as usize;
    let arcount = u16::from_be_bytes([packet[10], packet[11]]) as usize;

    let mut offset = 12usize;

    // Skip question entries.
    for _ in 0..qdcount {
        let (_, next_off) = read_dns_name(packet, offset)?;
        offset = next_off
            .checked_add(4)
            .ok_or(MdnsParseError::TruncatedPacket(next_off))?;
        if offset > packet.len() {
            return Err(MdnsParseError::TruncatedPacket(offset));
        }
    }

    let total_rrs = ancount
        .saturating_add(nscount)
        .saturating_add(arcount);
    let mut records = Vec::with_capacity(total_rrs.min(128));

    for _ in 0..total_rrs {
        if offset >= packet.len() {
            break;
        }
        let (name, after_name) = read_dns_name(packet, offset)?;
        if after_name + 10 > packet.len() {
            return Err(MdnsParseError::TruncatedPacket(after_name));
        }
        let rtype = u16::from_be_bytes([packet[after_name], packet[after_name + 1]]);
        let ttl = u32::from_be_bytes([
            packet[after_name + 4],
            packet[after_name + 5],
            packet[after_name + 6],
            packet[after_name + 7],
        ]);
        let rdlength = u16::from_be_bytes([packet[after_name + 8], packet[after_name + 9]]) as usize;
        let rdata_start = after_name + 10;
        let rdata_end = rdata_start + rdlength;
        if rdata_end > packet.len() {
            return Err(MdnsParseError::TruncatedPacket(rdata_end));
        }

        let data = match rtype {
            TYPE_PTR => {
                let (target, _) = read_dns_name(packet, rdata_start)?;
                RecordData::Ptr(target)
            }
            TYPE_SRV if rdlength >= 6 => {
                let port = u16::from_be_bytes([packet[rdata_start + 4], packet[rdata_start + 5]]);
                let (target, _) = read_dns_name(packet, rdata_start + 6)?;
                RecordData::Srv { port, target }
            }
            TYPE_TXT => RecordData::Txt(parse_txt_rdata(&packet[rdata_start..rdata_end])),
            TYPE_A if rdlength == 4 => RecordData::A(Ipv4Addr::new(
                packet[rdata_start],
                packet[rdata_start + 1],
                packet[rdata_start + 2],
                packet[rdata_start + 3],
            )),
            TYPE_AAAA if rdlength == 16 => {
                let mut octets = [0u8; 16];
                octets.copy_from_slice(&packet[rdata_start..rdata_end]);
                RecordData::Aaaa(Ipv6Addr::from(octets))
            }
            _ => RecordData::Other,
        };

        records.push(RawRecord { name, ttl, data });
        offset = rdata_end;
    }

    Ok(records)
}

fn correlate_records(records: &[RawRecord]) -> MdnsPacket {
    let mut host_addrs: BTreeMap<String, BTreeMap<String, AddressLease>> = BTreeMap::new();
    let mut srvs: BTreeMap<String, (u16, String, u32)> = BTreeMap::new();
    let mut txts: BTreeMap<String, (BTreeMap<String, String>, u32)> = BTreeMap::new();
    let mut ptrs: Vec<(String, String, u32)> = Vec::new();

    for rec in records {
        let key = rec.name.to_ascii_lowercase();
        match &rec.data {
            RecordData::A(ip) => {
                host_addrs
                    .entry(key)
                    .or_default()
                    .insert(ip.to_string(), rec.ttl.into());
            }
            RecordData::Aaaa(ip) => {
                host_addrs
                    .entry(key)
                    .or_default()
                    .insert(ip.to_string(), rec.ttl.into());
            }
            RecordData::Srv { port, target } => {
                srvs.insert(key, (*port, target.clone(), rec.ttl));
            }
            RecordData::Txt(props) => {
                txts.insert(key, (props.clone(), rec.ttl));
            }
            RecordData::Ptr(instance) => {
                if !is_ignored_ptr_service(&rec.name) {
                    ptrs.push((rec.name.clone(), instance.clone(), rec.ttl));
                }
            }
            RecordData::Other => {}
        }
    }

    let addresses_for = |host: &str| {
        host_addrs
            .get(&host.to_ascii_lowercase())
            .into_iter()
            .flatten()
            .filter(|(_, lease)| matches!(lease, AddressLease::Renew(_)))
            .map(|(address, _)| address.clone())
            .collect()
    };
    let mut out = Vec::new();
    let mut seen_instances = std::collections::HashSet::new();

    // Primary correlation: PTR -> SRV + TXT + A/AAAA.
    for (service_type, instance_name, ptr_ttl) in ptrs {
        let inst_key = instance_name.to_ascii_lowercase();
        seen_instances.insert(inst_key.clone());

        let (port, host, srv_ttl) = srvs
            .get(&inst_key)
            .map(|(p, h, t)| (Some(*p), Some(h.clone()), Some(*t)))
            .unwrap_or((None, None, None));

        let (txt, txt_ttl) = txts
            .get(&inst_key)
            .map(|(m, t)| (m.clone(), Some(*t)))
            .unwrap_or_default();

        let addresses = host.as_deref().map(addresses_for).unwrap_or_default();

        let ttl_secs = combine_ttls(&[Some(ptr_ttl), srv_ttl, txt_ttl]);

        out.push(MdnsServiceRecord {
            service_type,
            instance_name,
            host,
            port,
            addresses,
            txt,
            ttl_secs,
        });
    }

    // Secondary: SRV records without a PTR in the same packet (e.g. unsolicited refresh).
    for (inst_key, (port, host, srv_ttl)) in srvs {
        if seen_instances.contains(&inst_key) {
            continue;
        }
        if let Some(service_type) = infer_service_type_from_instance(&inst_key) {
            if is_ignored_ptr_service(&service_type) {
                continue;
            }
            let (txt, txt_ttl) = txts
                .get(&inst_key)
                .map(|(m, t)| (m.clone(), Some(*t)))
                .unwrap_or_default();
            let addresses = addresses_for(&host);
            let ttl_secs = combine_ttls(&[Some(srv_ttl), txt_ttl]);
            out.push(MdnsServiceRecord {
                service_type,
                instance_name: inst_key,
                host: Some(host),
                port: Some(port),
                addresses,
                txt,
                ttl_secs,
            });
        }
    }

    MdnsPacket {
        services: out,
        addresses: host_addrs,
    }
}

/// Returns true for PTR owner names that are reverse lookups, subtype aliases, or meta-browse
/// noise rather than direct DNS-SD service announcements.
fn is_ignored_ptr_service(name: &str) -> bool {
    let lower = name.trim().trim_end_matches('.').to_ascii_lowercase();
    lower.starts_with("_services._dns-sd._udp")
        || lower == "in-addr.arpa"
        || lower.ends_with(".in-addr.arpa")
        || lower == "ip6.arpa"
        || lower.ends_with(".ip6.arpa")
        || lower.contains("._sub.")
}

/// The browse interval can outlast a short SRV or TXT lease. Keep the
/// longest service lease unless a goodbye explicitly withdraws it.
fn combine_ttls(ttls: &[Option<u32>]) -> u32 {
    if ttls.contains(&Some(0)) {
        return 0;
    }
    ttls.iter().flatten().copied().max().unwrap_or(0)
}

fn infer_service_type_from_instance(instance: &str) -> Option<String> {
    let (_, rest) = instance.split_once('.')?;
    if rest.starts_with('_') {
        Some(rest.to_string())
    } else {
        None
    }
}

fn parse_txt_rdata(rdata: &[u8]) -> BTreeMap<String, String> {
    let mut map = BTreeMap::new();
    let mut pos = 0usize;
    while pos < rdata.len() {
        let len = rdata[pos] as usize;
        pos += 1;
        if pos + len > rdata.len() {
            break;
        }
        let slice = &rdata[pos..pos + len];
        pos += len;
        if slice.is_empty() {
            continue;
        }
        let text = String::from_utf8_lossy(slice);
        if let Some((k, v)) = text.split_once('=') {
            if !k.is_empty() {
                map.insert(k.to_string(), v.to_string());
            }
        } else {
            map.insert(text.into_owned(), "true".to_string());
        }
    }
    map
}

fn read_dns_name(packet: &[u8], start: usize) -> Result<(String, usize), MdnsParseError> {
    let mut labels = Vec::new();
    let mut pos = start;
    let mut end_offset: Option<usize> = None;
    let mut jumps = 0usize;
    let mut wire_len = 1;

    loop {
        if pos >= packet.len() {
            return Err(MdnsParseError::TruncatedPacket(pos));
        }
        let len = packet[pos];
        if len == 0 {
            if end_offset.is_none() {
                end_offset = Some(pos + 1);
            }
            break;
        }
        if (len & 0xC0) == 0xC0 {
            if pos + 1 >= packet.len() {
                return Err(MdnsParseError::TruncatedPacket(pos));
            }
            jumps += 1;
            if jumps > MAX_COMPRESSION_JUMPS {
                return Err(MdnsParseError::CompressionLoop);
            }
            let ptr = (((len & 0x3F) as usize) << 8) | (packet[pos + 1] as usize);
            if ptr >= packet.len() {
                return Err(MdnsParseError::InvalidPointer(ptr));
            }
            if end_offset.is_none() {
                end_offset = Some(pos + 2);
            }
            pos = ptr;
            continue;
        }

        let label_len = len as usize;
        wire_len += 1 + label_len;
        if label_len > 63 || wire_len > 255 {
            return Err(MdnsParseError::InvalidName);
        }
        pos += 1;
        if pos + label_len > packet.len() {
            return Err(MdnsParseError::TruncatedPacket(pos + label_len));
        }
        let label = String::from_utf8_lossy(&packet[pos..pos + label_len]).into_owned();
        labels.push(label);
        pos += label_len;
    }

    Ok((labels.join("."), end_offset.unwrap_or(pos)))
}

/// Encodes a clean-room RFC 6762 binary mDNS PTR query packet for one or more service types.
///
/// Sets the RFC 6762 QU (unicast-response) bit on QCLASS when `unicast_response` is `true`.
pub fn encode_mdns_ptr_query(service_types: &[&str], unicast_response: bool) -> Vec<u8> {
    encode_mdns_query(service_types, TYPE_PTR, unicast_response)
}

/// Query the same record type for one or more local DNS-SD names.
pub fn encode_mdns_query(names: &[&str], record_type: u16, unicast_response: bool) -> Vec<u8> {
    let qnames: Vec<String> = names
        .iter()
        .map(|s| s.trim().trim_end_matches('.'))
        .filter(|s| !s.is_empty())
        .map(|s| {
            if s.to_ascii_lowercase().ends_with(".local") {
                s.to_string()
            } else {
                format!("{s}.local")
            }
        })
        .collect();

    let mut buf = Vec::with_capacity(12 + qnames.len() * 32);
    // DNS header: ID=0, Flags=0x0000 (standard query), QD=qnames.len(), AN=0, NS=0, AR=0
    buf.extend_from_slice(&0u16.to_be_bytes());
    buf.extend_from_slice(&0u16.to_be_bytes());
    buf.extend_from_slice(&(qnames.len().min(u16::MAX as usize) as u16).to_be_bytes());
    buf.extend_from_slice(&0u16.to_be_bytes());
    buf.extend_from_slice(&0u16.to_be_bytes());
    buf.extend_from_slice(&0u16.to_be_bytes());

    let qclass = if unicast_response {
        CLASS_QU_BIT | CLASS_IN
    } else {
        CLASS_IN
    };
    for qname in qnames.iter().take(u16::MAX as usize) {
        write_dns_name(&mut buf, qname);
        buf.extend_from_slice(&record_type.to_be_bytes());
        buf.extend_from_slice(&qclass.to_be_bytes());
    }
    buf
}

/// Encodes a clean-room RFC 6762/6763 binary mDNS response packet for a service record.
///
/// Useful for generating valid wire-format mDNS announcements and goodbye packets (`ttl_secs = 0`)
/// in tests and responders.
pub fn encode_mdns_response(record: &MdnsServiceRecord) -> Vec<u8> {
    let mut ancount: u16 = 1; // PTR
    if record.host.is_some() && record.port.is_some() {
        ancount += 1; // SRV
    }
    if !record.txt.is_empty() {
        ancount += 1; // TXT
    }
    let mut arcount: u16 = 0;
    for addr in &record.addresses {
        if addr.parse::<Ipv4Addr>().is_ok() || addr.parse::<Ipv6Addr>().is_ok() {
            arcount += 1;
        }
    }

    let mut buf = Vec::with_capacity(256);
    // DNS header: ID=0, Flags=0x8400 (Response + Authoritative), QD=0, AN=ancount, NS=0, AR=arcount
    buf.extend_from_slice(&0u16.to_be_bytes());
    buf.extend_from_slice(&0x8400u16.to_be_bytes());
    buf.extend_from_slice(&0u16.to_be_bytes());
    buf.extend_from_slice(&ancount.to_be_bytes());
    buf.extend_from_slice(&0u16.to_be_bytes());
    buf.extend_from_slice(&arcount.to_be_bytes());

    // PTR record
    let mut ptr_rdata = Vec::new();
    write_dns_name(&mut ptr_rdata, &record.instance_name);
    write_rr(&mut buf, &record.service_type, TYPE_PTR, record.ttl_secs, &ptr_rdata);

    // SRV record
    if let (Some(host), Some(port)) = (&record.host, record.port) {
        let mut srv_rdata = Vec::new();
        srv_rdata.extend_from_slice(&0u16.to_be_bytes()); // priority
        srv_rdata.extend_from_slice(&0u16.to_be_bytes()); // weight
        srv_rdata.extend_from_slice(&port.to_be_bytes());
        write_dns_name(&mut srv_rdata, host);
        write_rr(
            &mut buf,
            &record.instance_name,
            TYPE_SRV,
            record.ttl_secs,
            &srv_rdata,
        );
    }

    // TXT record
    if !record.txt.is_empty() {
        let mut txt_rdata = Vec::new();
        for (k, v) in &record.txt {
            let entry = format!("{k}={v}");
            let bytes = entry.as_bytes();
            if bytes.len() <= 255 {
                txt_rdata.push(bytes.len() as u8);
                txt_rdata.extend_from_slice(bytes);
            }
        }
        write_rr(
            &mut buf,
            &record.instance_name,
            TYPE_TXT,
            record.ttl_secs,
            &txt_rdata,
        );
    }

    // Additional A / AAAA records
    if let Some(host) = &record.host {
        for addr in &record.addresses {
            if let Ok(v4) = addr.parse::<Ipv4Addr>() {
                write_rr(&mut buf, host, TYPE_A, record.ttl_secs, &v4.octets());
            } else if let Ok(v6) = addr.parse::<Ipv6Addr>() {
                write_rr(&mut buf, host, TYPE_AAAA, record.ttl_secs, &v6.octets());
            }
        }
    }

    buf
}

fn write_dns_name(buf: &mut Vec<u8>, name: &str) {
    for label in name.trim_end_matches('.').split('.') {
        if label.is_empty() {
            continue;
        }
        let bytes = label.as_bytes();
        let len = bytes.len().min(63);
        buf.push(len as u8);
        buf.extend_from_slice(&bytes[..len]);
    }
    buf.push(0);
}

fn write_rr(buf: &mut Vec<u8>, name: &str, rtype: u16, ttl: u32, rdata: &[u8]) {
    write_dns_name(buf, name);
    buf.extend_from_slice(&rtype.to_be_bytes());
    buf.extend_from_slice(&1u16.to_be_bytes()); // CLASS IN
    buf.extend_from_slice(&ttl.to_be_bytes());
    buf.extend_from_slice(&(rdata.len() as u16).to_be_bytes());
    buf.extend_from_slice(rdata);
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn roundtrips_binary_mdns_service_announcement_and_goodbye() {
        let input = MdnsServiceRecord {
            service_type: "_hap._tcp.local".to_string(),
            instance_name: "Front-Door._hap._tcp.local".to_string(),
            host: Some("front-door.local".to_string()),
            port: Some(51826),
            addresses: vec!["192.168.1.42".to_string()],
            txt: BTreeMap::from([
                ("md".to_string(), "SmartLock-Pro".to_string()),
                ("id".to_string(), "AA:BB:CC:DD:EE:FF".to_string()),
            ]),
            ttl_secs: 120,
        };

        let wire = encode_mdns_response(&input);
        let parsed = parse_mdns_packet(&wire).unwrap();
        assert_eq!(parsed, vec![input]);
    }

    #[test]
    fn browse_goodbyes_remove_one_address_then_the_whole_service() {
        let rec = MdnsServiceRecord {
            service_type: "_test._tcp.local".into(),
            instance_name: "device._test._tcp.local".into(),
            host: Some("device.local".into()),
            port: Some(80),
            addresses: vec!["192.0.2.1".into(), "::1".into()],
            txt: BTreeMap::new(),
            ttl_secs: 300,
        };
        let mut answers = MdnsAnswers::default();
        answers.ingest(&encode_mdns_response(&rec)).unwrap();
        let mut packet = vec![0, 0, 0x84, 0, 0, 0, 0, 1, 0, 0, 0, 0];
        write_rr(&mut packet, "DEVICE.local", TYPE_A, 0, &[192, 0, 2, 1]);
        answers.ingest(&packet).unwrap();
        assert_eq!(answers.services()[0].addresses, ["::1"]);

        let mut ptr = Vec::new();
        write_dns_name(&mut ptr, &rec.instance_name);
        packet.truncate(12);
        write_rr(&mut packet, &rec.service_type, TYPE_PTR, 0, &ptr);
        answers.ingest(&packet).unwrap();
        assert!(answers.services().is_empty(), "no stale SRV fallback");
        answers.ingest(&encode_mdns_response(&rec)).unwrap();
        assert_eq!(answers.services().len(), 1);

        packet[7] = 2;
        let mut srv = vec![0, 0, 0, 0, 0, 80];
        write_dns_name(&mut srv, "device.local");
        write_rr(&mut packet, &rec.instance_name, TYPE_SRV, 120, &srv);
        answers.ingest(&packet).unwrap();
        assert!(
            answers.services().is_empty(),
            "goodbye wins within one response"
        );
    }

    #[test]
    fn guards_against_compression_pointer_loop() {
        // Response header with 1 answer whose name points back to offset 12 (self-loop).
        let malicious = vec![
            0x00, 0x00, 0x84, 0x00, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0xC0, 0x0C,
        ];
        assert_eq!(
            parse_mdns_packet(&malicious).unwrap_err(),
            MdnsParseError::CompressionLoop
        );
    }

    #[test]
    fn filters_reverse_lookup_and_subtype_ptr_noise() {
        let mut buf = Vec::new();
        // Header: response, 4 answers
        buf.extend_from_slice(&0u16.to_be_bytes());
        buf.extend_from_slice(&0x8400u16.to_be_bytes());
        buf.extend_from_slice(&0u16.to_be_bytes());
        buf.extend_from_slice(&4u16.to_be_bytes());
        buf.extend_from_slice(&0u16.to_be_bytes());
        buf.extend_from_slice(&0u16.to_be_bytes());

        // 1. IPv4 reverse lookup PTR
        let mut rdata = Vec::new();
        write_dns_name(&mut rdata, "printer.local");
        write_rr(&mut buf, "10.1.168.192.in-addr.arpa", TYPE_PTR, 120, &rdata);

        // 2. IPv6 reverse lookup PTR
        rdata.clear();
        write_dns_name(&mut rdata, "apple-tv.local");
        write_rr(
            &mut buf,
            "1.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.8.e.f.ip6.arpa",
            TYPE_PTR,
            120,
            &rdata,
        );

        // 3. DNS-SD subtype PTR
        rdata.clear();
        write_dns_name(&mut rdata, "3840._matterc._udp.local");
        write_rr(&mut buf, "_L3840._sub._matterc._udp.local", TYPE_PTR, 120, &rdata);

        // 4. Legitimate Hue service PTR
        rdata.clear();
        write_dns_name(&mut rdata, "Philips Hue Bridge._hue._tcp.local");
        write_rr(&mut buf, "_hue._tcp.local", TYPE_PTR, 4500, &rdata);

        let parsed = parse_mdns_packet(&buf).expect("valid mDNS packet");
        assert_eq!(
            parsed.len(),
            1,
            "reverse lookups and _sub PTRs must be filtered; got: {parsed:?}"
        );
        assert_eq!(parsed[0].service_type, "_hue._tcp.local");
    }

    #[test]
    fn browse_correlates_subtype_and_split_replies_on_one_link() {
        let name = "lamp._matterc._udp.local";
        let mut ptr = Vec::new();
        write_dns_name(&mut ptr, name);
        let mut srv = vec![0, 0, 0, 0, 0x15, 0xa4];
        write_dns_name(&mut srv, "lamp.local");
        let mut answers = MdnsAnswers::default();
        for (owner, kind, data) in [
            ("_L3840._sub._matterc._udp.local", TYPE_PTR, ptr),
            (name, TYPE_SRV, srv),
            ("lamp.local", TYPE_AAAA, Ipv6Addr::LOCALHOST.octets().to_vec()),
            (name, TYPE_TXT, b"\x06D=3840\x04CM=1".to_vec()),
        ] {
            let mut packet = vec![0, 0, 0x84, 0, 0, 0, 0, 1, 0, 0, 0, 0];
            write_rr(&mut packet, owner, kind, 120, &data);
            answers.ingest(&packet).unwrap();
            if kind == TYPE_PTR {
                assert_eq!(answers.services()[0].service_type, "_matterc._udp.local");
            }
        }
        let services = answers.services();
        assert_eq!(services.len(), 1);
        assert_eq!(services[0].addresses, ["::1"]);
        assert_eq!(services[0].txt["D"], "3840");
        assert_eq!(services[0].port, Some(5540));
    }

    #[test]
    fn long_ptr_keeps_service_live_without_extending_address_leases() {
        let mut buf = Vec::new();
        // Header: response, 5 answers including independent A and AAAA leases.
        buf.extend_from_slice(&0u16.to_be_bytes());
        buf.extend_from_slice(&0x8400u16.to_be_bytes());
        buf.extend_from_slice(&0u16.to_be_bytes());
        buf.extend_from_slice(&5u16.to_be_bytes());
        buf.extend_from_slice(&0u16.to_be_bytes());
        buf.extend_from_slice(&0u16.to_be_bytes());

        let mut ptr_rdata = Vec::new();
        write_dns_name(&mut ptr_rdata, "Philips Hue._hue._tcp.local");
        write_rr(&mut buf, "_hue._tcp.local", TYPE_PTR, 4500, &ptr_rdata);

        let mut srv_rdata = Vec::new();
        srv_rdata.extend_from_slice(&0u16.to_be_bytes());
        srv_rdata.extend_from_slice(&0u16.to_be_bytes());
        srv_rdata.extend_from_slice(&443u16.to_be_bytes());
        write_dns_name(&mut srv_rdata, "hue-bridge.local");
        write_rr(&mut buf, "Philips Hue._hue._tcp.local", TYPE_SRV, 120, &srv_rdata);

        let txt_entry = b"bridgeid=001788FFFE100491";
        let mut txt_rdata = vec![txt_entry.len() as u8];
        txt_rdata.extend_from_slice(txt_entry);
        write_rr(&mut buf, "Philips Hue._hue._tcp.local", TYPE_TXT, 120, &txt_rdata);

        write_rr(&mut buf, "hue-bridge.local", TYPE_A, 2, &[192, 0, 2, 1]);
        write_rr(
            &mut buf,
            "hue-bridge.local",
            TYPE_AAAA,
            7,
            &Ipv6Addr::LOCALHOST.octets(),
        );
        let observations = MdnsPacket::parse(&buf).unwrap().observations("lan", None);
        let [crate::DiscoveryObservation::Announce(candidate)] = observations.as_slice() else {
            panic!("expected one candidate");
        };
        assert_eq!(candidate.address_leases["192.0.2.1"], 2.into());
        assert_eq!(candidate.address_leases["::1"], 7.into());
        let parsed = parse_mdns_packet(&buf).expect("valid mDNS packet");
        assert_eq!(parsed.len(), 1);
        assert_eq!(parsed[0].ttl_secs, 4500);
        assert_eq!(candidate.ttl_secs, 4500);
    }

    #[test]
    fn encodes_rfc6762_mdns_ptr_query_packet() {
        let query = encode_mdns_ptr_query(&["_hue._tcp", "_hap._tcp.local."], true);
        assert!(query.len() > 12);
        // ID=0, Flags=0 (QR=0 query), QDCOUNT=2, AN/NS/AR=0
        assert_eq!(&query[0..4], &[0x00, 0x00, 0x00, 0x00]);
        assert_eq!(u16::from_be_bytes([query[4], query[5]]), 2);
        assert_eq!(&query[6..12], &[0, 0, 0, 0, 0, 0]);

        let (q1, off1) = read_dns_name(&query, 12).expect("q1 name");
        assert_eq!(q1, "_hue._tcp.local");
        assert_eq!(u16::from_be_bytes([query[off1], query[off1 + 1]]), TYPE_PTR);
        assert_eq!(
            u16::from_be_bytes([query[off1 + 2], query[off1 + 3]]),
            CLASS_QU_BIT | CLASS_IN
        );

        let (q2, off2) = read_dns_name(&query, off1 + 4).expect("q2 name");
        assert_eq!(q2, "_hap._tcp.local");
        assert_eq!(u16::from_be_bytes([query[off2], query[off2 + 1]]), TYPE_PTR);
        assert_eq!(
            u16::from_be_bytes([query[off2 + 2], query[off2 + 3]]),
            CLASS_QU_BIT | CLASS_IN
        );
        assert_eq!(off2 + 4, query.len());

        // Multicast query (unicast_response = false) clears QU bit.
        let mquery = encode_mdns_ptr_query(&["_hue._tcp.local"], false);
        let (_, moff) = read_dns_name(&mquery, 12).expect("mquery name");
        assert_eq!(
            u16::from_be_bytes([mquery[moff + 2], mquery[moff + 3]]),
            CLASS_IN
        );

        // Queries (QR=0) parse as empty response list rather than error.
        assert_eq!(
            parse_mdns_packet(&query).expect("query ignored cleanly"),
            Vec::new()
        );
    }

    #[test]
    fn goodbye_zero_ttl_overrides_other_non_zero_ttls() {
        assert_eq!(combine_ttls(&[Some(0), Some(4500), Some(120)]), 0);
        assert_eq!(combine_ttls(&[Some(4500), Some(0), Some(120)]), 0);
        assert_eq!(combine_ttls(&[Some(4500), Some(120), Some(120)]), 4500);
    }
}
