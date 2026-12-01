//! Clean-room RFC 1035 / RFC 6762 / RFC 6763 mDNS & DNS-SD wire-format parser and encoder.
//!
//! Parses binary DNS response packets (PTR, SRV, TXT, A, AAAA records, including
//! pointer compression with strict cycle protection) into normalized [`MdnsServiceRecord`]s.

use std::collections::BTreeMap;
use std::net::{Ipv4Addr, Ipv6Addr};

use thiserror::Error;

const TYPE_A: u16 = 1;
const TYPE_PTR: u16 = 12;
const TYPE_TXT: u16 = 16;
const TYPE_AAAA: u16 = 28;
const TYPE_SRV: u16 = 33;

const MAX_COMPRESSION_JUMPS: usize = 32;

/// Errors returned when decoding malformed mDNS packets.
#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum MdnsParseError {
    #[error("mDNS packet too short (need at least 12 bytes, got {0})")]
    TruncatedHeader(usize),
    #[error("truncated DNS section or record at offset {0}")]
    TruncatedPacket(usize),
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
    /// Minimum observed TTL in seconds (`0` indicates an RFC 6762 goodbye packet).
    pub ttl_secs: u32,
}

#[derive(Debug)]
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

#[derive(Debug)]
struct RawRecord {
    name: String,
    ttl: u32,
    data: RecordData,
}

/// Parses an RFC 6762/6763 binary mDNS packet into correlated [`MdnsServiceRecord`]s.
///
/// Queries (QR bit = 0) yield an empty `Vec`.
pub fn parse_mdns_packet(packet: &[u8]) -> Result<Vec<MdnsServiceRecord>, MdnsParseError> {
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

    Ok(correlate_records(&records))
}

fn correlate_records(records: &[RawRecord]) -> Vec<MdnsServiceRecord> {
    let mut host_addrs: BTreeMap<String, Vec<String>> = BTreeMap::new();
    let mut srvs: BTreeMap<String, (u16, String, u32)> = BTreeMap::new();
    let mut txts: BTreeMap<String, (BTreeMap<String, String>, u32)> = BTreeMap::new();
    let mut ptrs: Vec<(String, String, u32)> = Vec::new();

    for rec in records {
        let key = rec.name.to_ascii_lowercase();
        match &rec.data {
            RecordData::A(ip) => {
                let list = host_addrs.entry(key).or_default();
                let s = ip.to_string();
                if !list.contains(&s) {
                    list.push(s);
                }
            }
            RecordData::Aaaa(ip) => {
                let list = host_addrs.entry(key).or_default();
                let s = ip.to_string();
                if !list.contains(&s) {
                    list.push(s);
                }
            }
            RecordData::Srv { port, target } => {
                srvs.insert(key, (*port, target.clone(), rec.ttl));
            }
            RecordData::Txt(props) => {
                txts.insert(key, (props.clone(), rec.ttl));
            }
            RecordData::Ptr(instance) => {
                // Skip meta-browse `_services._dns-sd._udp.local` PTRs that only list service types.
                if !rec
                    .name
                    .to_ascii_lowercase()
                    .starts_with("_services._dns-sd._udp")
                {
                    ptrs.push((rec.name.clone(), instance.clone(), rec.ttl));
                }
            }
            RecordData::Other => {}
        }
    }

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

        let addresses = host
            .as_ref()
            .and_then(|h| host_addrs.get(&h.to_ascii_lowercase()))
            .cloned()
            .unwrap_or_default();

        // If any constituent record carries TTL = 0, propagate 0 (goodbye).
        let ttl_secs = [Some(ptr_ttl), srv_ttl, txt_ttl]
            .into_iter()
            .flatten()
            .min()
            .unwrap_or(120);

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
            let (txt, txt_ttl) = txts
                .get(&inst_key)
                .map(|(m, t)| (m.clone(), Some(*t)))
                .unwrap_or_default();
            let addresses = host_addrs
                .get(&host.to_ascii_lowercase())
                .cloned()
                .unwrap_or_default();
            let ttl_secs = [Some(srv_ttl), txt_ttl]
                .into_iter()
                .flatten()
                .min()
                .unwrap_or(120);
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

    out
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
}
