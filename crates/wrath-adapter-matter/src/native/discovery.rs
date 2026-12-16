//! Bounded, link-scoped DNS-SD for commissioning and operational recovery.
use std::collections::{BTreeMap, BTreeSet};
use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, SocketAddrV6};
use std::time::Duration;

use futures_util::future::join_all;
use socket2::Domain;
use socket_pktinfo::PktInfoUdpSocket;
use tokio::io::Interest;
use tokio::net::UdpSocket;
use tokio::time::{timeout_at, Instant};
use wrath_adapter_discovery::mdns::{
    encode_mdns_ptr_query, encode_mdns_query, MdnsAnswers, MdnsServiceRecord,
    TYPE_A, TYPE_AAAA, TYPE_SRV, TYPE_TXT,
};
use wrath_adapter_discovery::{MDNS_MULTICAST_V4, MDNS_PORT};
use wrath_adapter_sdk::{SdkError, SdkResult};
use wrath_matter::controller::PeerAddress;
use wrath_matter::discovery::{CommissionableTxt, CommissioningMode, OperationalInstance, OPERATIONAL_SERVICE};
use wrath_matter::ids::{CompressedFabricId, NodeId};
use wrath_matter::onboarding::OnboardingPayload;

use super::{LocalPeerAddr, DEFAULT_MATTER_UDP_PORT};

const SERVICE: &str = "_matterc._udp.local";
const V6: Ipv6Addr = Ipv6Addr::new(0xff02, 0, 0, 0, 0, 0, 0, 0xfb);
pub(super) type Answers = Vec<(u32, MdnsServiceRecord)>;

fn active(iface: &if_addrs::Interface) -> bool {
    iface.is_oper_up() && !iface.is_loopback() && !iface.is_p2p()
        && iface.index.is_some_and(|i| i != 0)
}

pub(super) async fn browse(payload: &OnboardingPayload) -> SdkResult<Answers> {
    let subtype = match payload {
        OnboardingPayload::Qr(q) => format!("_L{}", q.discriminator.get()),
        OnboardingPayload::Manual(m) => format!("_S{}", m.discriminator.get()),
    };
    let query = encode_mdns_ptr_query(&[SERVICE, &format!("{subtype}._sub.{SERVICE}")], true);
    query_links(&query, &[]).await
}

enum ProbeState {
    Waiting {
        next_at: Option<Instant>,
    },
    InFlight {
        next_at: Instant,
        batch: BTreeMap<NodeId, PeerAddress>,
    },
}
pub(super) struct Schedule {
    state: ProbeState,
    cursor: usize,
}
impl Default for Schedule {
    fn default() -> Self {
        Self {
            state: ProbeState::Waiting { next_at: None },
            cursor: 0,
        }
    }
}
impl Schedule {
    pub fn next(&self) -> Option<Instant> {
        match self.state {
            ProbeState::Waiting { next_at } => next_at,
            ProbeState::InFlight { next_at, .. } => Some(next_at),
        }
    }
    pub fn in_flight(&self) -> bool {
        matches!(self.state, ProbeState::InFlight { .. })
    }
    pub fn finish(&mut self) -> Option<BTreeMap<NodeId, PeerAddress>> {
        let ProbeState::InFlight {
            next_at,
            ref mut batch,
        } = self.state
        else {
            return None;
        };
        let result = std::mem::take(batch);
        self.state = ProbeState::Waiting {
            next_at: Some(next_at),
        };
        Some(result)
    }
    // The shell owns one probe at a time. Once a node leaves this batch it cannot
    // rejoin it, even if a new session drops before the answer arrives.
    pub fn update<'a>(
        &mut self,
        now: Instant,
        offline: impl Iterator<Item = (NodeId, &'a PeerAddress)> + Clone,
    ) -> Option<Vec<NodeId>> {
        let count = offline.clone().count();
        if count == 0 {
            self.state = ProbeState::Waiting { next_at: None };
            return None;
        }
        if let ProbeState::InFlight { next_at, batch } = &mut self.state {
            batch.retain(|id, addr| offline.clone().any(|(n, a)| n == *id && a == addr));
            if batch.is_empty() {
                self.state = ProbeState::Waiting {
                    next_at: Some(*next_at),
                };
            }
            return None;
        }
        let later = now + Duration::from_secs(30);
        let Some(due) = self.next() else {
            self.state = ProbeState::Waiting {
                next_at: Some(later),
            };
            return None;
        };
        if now < due {
            return None;
        }
        // Keep the SRV question packet below the IPv6 minimum MTU, rotating
        // through larger fabrics rather than starving higher node ids.
        let mut batch = BTreeMap::new();
        batch.extend(
            offline
                .cycle()
                .skip(self.cursor % count)
                .take(count.min(20))
                .map(|(node, addr)| (node, addr.clone())),
        );
        self.cursor = (self.cursor + batch.len()) % count;
        let nodes = batch.keys().copied().collect();
        self.state = ProbeState::InFlight {
            next_at: later,
            batch,
        };
        Some(nodes)
    }
}

// Matter Core 1.4.1 §4.3.2.6: re-resolve known instances, never browse the fabric.
pub(super) async fn resolve(fabric: CompressedFabricId, nodes: Vec<NodeId>) -> SdkResult<Vec<(NodeId, LocalPeerAddr)>> {
    let instances: Vec<_> = nodes.into_iter().map(|node_id| OperationalInstance {
        compressed_fabric_id: fabric, node_id,
    }).collect();
    let names: Vec<_> = instances.iter().map(|i| format!("{i}.{OPERATIONAL_SERVICE}.local")).collect();
    let query = encode_mdns_query(&names.iter().map(String::as_str).collect::<Vec<_>>(), TYPE_SRV, true);
    let mut candidates = Vec::new();
    for (index, record) in query_links(&query, &instances).await? {
        if let Ok(instance) = OperationalInstance::parse_fqdn(&record.instance_name.to_ascii_lowercase()) {
            candidates.extend(peers(&record, index, None).map(|peer| (instance.node_id, peer)));
        }
    }
    candidates.sort_by_key(|(_, peer)| priority(peer));
    Ok(candidates)
}

async fn query_links(query: &[u8], instances: &[OperationalInstance]) -> SdkResult<Answers> {
    let mut seen = BTreeSet::new();
    let interfaces = if_addrs::get_if_addrs().map_err(failed)?;
    let probes = interfaces.iter().filter(|i| active(i))
        .filter_map(|i| Some((i.ip(), i.index?)))
        .filter(|(ip, index)| seen.insert((*index, ip.is_ipv6())))
        .take(32)
        .map(|(ip, index)| probe(ip, index, query, instances));
    combine(join_all(probes).await)
}

fn failed(err: impl std::fmt::Display) -> SdkError {
    SdkError::handler("matter_discovery_failed", format!(
        "Cannot send Matter mDNS queries: {err}. Check the hub's network and, on macOS, System Settings > Privacy & Security > Local Network, or pass --host <IP>."
    ))
}

fn combine(results: Vec<io::Result<Answers>>) -> SdkResult<Answers> {
    let mut answers = None;
    let mut errors = BTreeSet::new();
    for result in results {
        match result {
            Ok(records) => answers.get_or_insert_with(Vec::new).extend(records),
            Err(err) => {
                errors.insert(err.to_string());
            }
        }
    }
    answers.ok_or_else(|| if errors.is_empty() {
        failed("no active multicast interface")
    } else {
        failed(errors.into_iter().collect::<Vec<_>>().join("; "))
    })
}

async fn probe(ip: IpAddr, index: u32, query: &[u8], instances: &[OperationalInstance]) -> io::Result<Answers> {
    // An ephemeral port requests unicast replies. Confirm multicast membership
    // and select the outbound interface explicitly, including on IPv4.
    let socket = PktInfoUdpSocket::new(if ip.is_ipv4() { Domain::IPV4 } else { Domain::IPV6 })?;
    socket.set_nonblocking(true)?;
    let target = match ip {
        IpAddr::V4(v4) => {
            socket.bind(&SocketAddr::from((Ipv4Addr::UNSPECIFIED, 0)).into())?;
            socket.join_multicast_v4(&MDNS_MULTICAST_V4, &v4)?;
            socket.set_multicast_if_v4(&v4)?;
            SocketAddr::from((MDNS_MULTICAST_V4, MDNS_PORT))
        }
        IpAddr::V6(_) => {
            socket.bind(&SocketAddr::from((Ipv6Addr::UNSPECIFIED, 0)).into())?;
            socket.join_multicast_v6(&V6, index)?;
            socket.set_multicast_if_v6(index)?;
            SocketAddr::V6(SocketAddrV6::new(V6, MDNS_PORT, 0, index))
        }
    };
    let udp = UdpSocket::from_std(socket.try_clone_std()?)?;
    let target = target.into();
    socket.send_to(query, &target)?;
    let mut answers = MdnsAnswers::default();
    let mut asked = BTreeSet::new();
    let mut buf = vec![0; 4096];
    let start = Instant::now();
    let end = start + Duration::from_secs(4);
    let mut until = if instances.is_empty() { start + Duration::from_millis(800) } else { end };
    let wanted = |r: &MdnsServiceRecord| matches_query(r, instances);
    for _ in 0..128 {
        if Instant::now() >= end {
            break;
        }
        let recv = udp.async_io(Interest::READABLE, || socket.recv(&mut buf));
        let (len, info) = match timeout_at(until, recv).await {
            Ok(Ok(packet)) => packet,
            Ok(Err(_)) => break,
            Err(_) if until == end => break,
            Err(_) => {
                let _ = socket.send_to(query, &target);
                until = end;
                continue;
            }
        };
        // Never infer the receiving link from the send order or DNS data.
        if info.if_index != u64::from(index) || len > buf.len() || answers.ingest(&buf[..len]).is_err() {
            continue;
        }
        for record in answers.services().into_iter().filter(wanted) {
            let mut ask = |name: &str, types: [u16; 2]| {
                if asked.len() < 32 && asked.insert(name.to_ascii_lowercase()) {
                    for kind in types {
                        let _ = socket.send_to(&encode_mdns_query(&[name], kind, true), &target);
                    }
                }
            };
            if instances.is_empty() && (record.host.is_none() || record.txt.is_empty()) {
                ask(&record.instance_name, [TYPE_SRV, TYPE_TXT]);
            }
            if let Some(host) = unresolved(&record, index) {
                ask(host, [TYPE_AAAA, TYPE_A]);
            }
        }
    }
    Ok(answers.services().into_iter().filter(wanted).map(|r| (index, r)).collect())
}

fn peers(record: &MdnsServiceRecord, index: u32, port: Option<u16>) -> impl Iterator<Item = LocalPeerAddr> + '_ {
    let port = port.or(record.port.filter(|p| *p != 0)).unwrap_or(DEFAULT_MATTER_UDP_PORT);
    record.addresses.iter().filter_map(move |raw| {
        let addr = match raw.parse().ok()? {
            IpAddr::V6(ip) if ip.is_unicast_link_local() => SocketAddrV6::new(ip, port, 0, index).into(),
            ip => SocketAddr::new(ip, port),
        };
        LocalPeerAddr::parse(addr).ok()
    })
}

fn unresolved(record: &MdnsServiceRecord, index: u32) -> Option<&str> {
    record.host.as_deref().filter(|_| peers(record, index, None).next().is_none())
}

fn matches_query(r: &MdnsServiceRecord, instances: &[OperationalInstance]) -> bool {
    if r.ttl_secs == 0 { return false; }
    if instances.is_empty() { return r.service_type.eq_ignore_ascii_case(SERVICE); }
    let name = r.instance_name.to_ascii_lowercase();
    r.service_type.eq_ignore_ascii_case("_matter._tcp.local")
        && name.ends_with(".local") && r.port.is_some_and(|p| p != 0)
        && OperationalInstance::parse_fqdn(&name).is_ok_and(|i| instances.contains(&i))
}

pub(super) fn select(
    records: Answers,
    payload: &OnboardingPayload,
    port: Option<u16>,
) -> SdkResult<Vec<LocalPeerAddr>> {
    let expected = payload.vendor_product().filter(|(vid, _)| vid.get() != 0);
    let mut nodes = BTreeMap::new();
    for (index, record) in records {
        let txt = record.txt.iter().map(|(k, v)| (k.as_str(), v.as_str()));
        let Ok(txt) = CommissionableTxt::parse(txt) else { continue };
        if txt.commissioning_mode == CommissioningMode::Disabled
            || !payload.discriminator().matches(txt.discriminator)
        {
            continue;
        }
        let preferred = expected.zip(txt.vendor_product).is_some_and(|((v, p), vp)| {
            v == vp.vendor_id && (p.get() == 0 || vp.product_id.is_none_or(|pid| pid == p))
        });
        for peer in peers(&record, index, port) {
            let (matches, candidates) = nodes.entry(record.instance_name.to_ascii_lowercase())
                .or_insert((false, Vec::new()));
            *matches |= preferred;
            candidates.push(peer);
        }
    }
    if nodes.values().any(|(preferred, _)| *preferred) {
        nodes.retain(|_, (preferred, _)| *preferred);
    }
    let mut candidates = nodes.into_values();
    let Some((_, mut peers)) = candidates.next() else {
        return Err(SdkError::handler("matter_not_found",
            "No matching Matter device found. Put it in pairing mode or pass --host <IP>"));
    };
    if candidates.next().is_some() {
        return Err(SdkError::handler("ambiguous_matter_device",
            "Multiple devices match. Use the QR code or pass --host <IP>"));
    }
    peers.sort_by_key(priority);
    peers.dedup();
    peers.truncate(8);
    Ok(peers)
}

fn priority(peer: &LocalPeerAddr) -> (u8, SocketAddr) {
    let addr = peer.socket_addr();
    let priority = match addr.ip() {
        IpAddr::V6(ip) if ip.is_unique_local() => 0,
        IpAddr::V4(ip) if ip.is_private() => 1,
        _ => 2,
    };
    (priority, addr)
}

#[cfg(test)]
mod tests {
    use super::*;
    use if_addrs::{IfAddr, IfOperStatus, Ifv6Addr, Interface};
    use wrath_matter::ids::{ProductId, VendorId};
    use wrath_matter::onboarding::{Discriminator, ManualPairingCode};

    #[tokio::test(start_paused = true)]
    async fn operational_batches_only_while_offline_and_discard_recovered_peers() {
        let mut schedule = Schedule::default();
        let now = Instant::now();
        let node = NodeId::new(7).unwrap();
        let old = PeerAddress::new("[fd00::1]:5540").unwrap();
        let offline = || [(node, &old)].into_iter();
        schedule.update(now, std::iter::empty());
        assert_eq!(schedule.next(), None);
        schedule.update(now, offline());
        assert_eq!(schedule.next(), Some(now + Duration::from_secs(30)));
        schedule.update(now + Duration::from_secs(29), offline());
        assert!(!schedule.in_flight());
        let due = schedule.next().unwrap();
        assert_eq!(schedule.update(due, offline()), Some(vec![node]));
        assert!(
            matches!(&schedule.state, ProbeState::InFlight { batch, .. } if batch.get(&node) == Some(&old))
        );
        assert_eq!(schedule.next(), Some(due + Duration::from_secs(30)));
        schedule.update(due, std::iter::empty());
        schedule.update(due, offline());
        assert!(schedule.finish().is_none());
        assert_eq!(
            schedule.update(due + Duration::from_secs(30), offline()),
            Some(vec![node])
        );
    }

    #[test]
    fn operational_srv_requires_requested_fabric_node_and_local_peer_on_receiving_link() {
        let name = "ABCDEF0102030405-0000000000000007._matter._tcp.local";
        let instance = OperationalInstance::parse_fqdn(name).unwrap();
        let record = MdnsServiceRecord {
            service_type: "_matter._tcp.local".into(), instance_name: name.to_lowercase(),
            host: Some("lamp.local".into()), port: Some(5555), txt: BTreeMap::new(),
            addresses: vec!["fe80::1".into(), "8.8.8.8".into(), "169.254.169.254".into()],
            ttl_secs: 120,
        };
        let mut answers = MdnsAnswers::default();
        answers.ingest(&wrath_adapter_discovery::mdns::encode_mdns_response(&record)).unwrap();
        let mut reply = answers.services().remove(0);
        assert!(matches_query(&reply, &[instance]));
        let scoped = peers(&reply, 3, None).collect::<Vec<_>>();
        assert_eq!(scoped.len(), 1);
        assert_eq!(scoped[0].socket_addr(), "[fe80::1%3]:5555".parse().unwrap());
        for wrong in [name.replace("ABC", "DEF"), name.replace("07.", "08."), name.replace(".local", ".invalid")] {
            reply.instance_name = wrong;
            assert!(!matches_query(&reply, &[instance]));
        }
        reply.instance_name = name.into();
        reply.port = Some(0);
        assert!(!matches_query(&reply, &[instance]));
    }

    #[test]
    fn filters_inactive_interfaces_and_only_fails_if_all_probes_fail() {
        let mut link = Interface {
            name: "lan".into(),
            addr: IfAddr::V6(Ifv6Addr {
                ip: "fe80::2".parse().unwrap(), netmask: Ipv6Addr::UNSPECIFIED,
                prefixlen: 64, broadcast: None,
            }),
            index: Some(3), oper_status: IfOperStatus::Up, is_p2p: false,
            #[cfg(windows)]
            adapter_name: String::new(),
        };
        assert!(active(&link));
        link.is_p2p = true;
        assert!(!active(&link));
        link.is_p2p = false;
        link.oper_status = IfOperStatus::Down;
        assert!(!active(&link));
        link.oper_status = IfOperStatus::Up;
        link.index = Some(0);
        assert!(!active(&link));
        link.index = Some(1);
        if let IfAddr::V6(addr) = &mut link.addr { addr.ip = Ipv6Addr::LOCALHOST; }
        assert!(!active(&link));
        let blocked = || Err(io::Error::from_raw_os_error(65));
        let err = combine(vec![blocked()]).unwrap_err();
        assert_eq!(err.error_code(), "matter_discovery_failed");
        assert!(err.to_string().contains("65") && err.to_string().contains("Local Network"));
        assert!(combine(vec![blocked(), Ok(vec![])]).unwrap().is_empty());
        assert!(combine(vec![]).is_err());
    }

    #[test]
    fn discriminator_mode_vendor_and_scope_select_only_usable_devices() {
        let mut manual = ManualPairingCode::parse("34970112332").unwrap();
        let vid = VendorId::new(123);
        let pid = ProductId::new(1);
        let qr = OnboardingPayload::Qr(crate::native::window_qr_payload(
            &manual, Discriminator::new(3840).unwrap(), vid, pid,
        ));
        let device = |id: &str, mode: &str, vendor: &str| (3, MdnsServiceRecord {
            service_type: SERVICE.into(),
            instance_name: format!("{id}.{SERVICE}"),
            host: Some("lamp.local".into()), port: Some(5555),
            addresses: vec!["fe80::1".into()], ttl_secs: 120,
            txt: [("D".into(), id.into()), ("CM".into(), mode.into()), ("VP".into(), vendor.into())].into(),
        });
        let a = device("3840", "1", "123+1");
        let mut partial = a.1.clone();
        partial.addresses = vec!["8.8.8.8".into(), "169.254.169.254".into()];
        let mut answers = MdnsAnswers::default();
        let mut ingest = |record| {
            answers.ingest(&wrath_adapter_discovery::mdns::encode_mdns_response(record)).unwrap();
            answers.services().remove(0)
        };
        assert_eq!(unresolved(&ingest(&partial), 3), Some("lamp.local"));
        let complete = ingest(&a.1);
        assert_eq!(unresolved(&complete, 3), None);
        let peers = select(vec![(3, complete)], &qr, None).unwrap();
        assert_eq!(peers.len(), 1);
        assert_eq!(peers[0].socket_addr(), "[fe80::1%3]:5555".parse().unwrap());
        let b = device("3841", "2", "124+1");
        let nodes = vec![a.clone(), b.clone()];
        assert_eq!(select(nodes.clone(), &qr, None).unwrap()[0].socket_addr(), "[fe80::1%3]:5555".parse().unwrap());
        let err = select(nodes.clone(), &OnboardingPayload::Manual(manual), None).unwrap_err();
        assert_eq!(err.error_code(), "ambiguous_matter_device");
        manual.vendor_product = Some((vid, pid));
        assert!(select(nodes, &OnboardingPayload::Manual(manual), None).is_ok());
        let disabled = device("3840", "0", "123+1");
        let err = select(vec![disabled, b, (0, a.1)], &qr, None).unwrap_err();
        assert_eq!(err.error_code(), "matter_not_found");
    }
}
