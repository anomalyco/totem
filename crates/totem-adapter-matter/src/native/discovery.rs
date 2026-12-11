//! One bounded, link-scoped DNS-SD browse per hostless owner request.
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
use totem_adapter_discovery::mdns::{
    encode_mdns_ptr_query, encode_mdns_query, MdnsAnswers, MdnsServiceRecord,
    TYPE_A, TYPE_AAAA, TYPE_SRV, TYPE_TXT,
};
use totem_adapter_discovery::{MDNS_MULTICAST_V4, MDNS_PORT};
use totem_adapter_sdk::{SdkError, SdkResult};
use totem_matter::discovery::{CommissionableTxt, CommissioningMode};
use totem_matter::onboarding::OnboardingPayload;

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
    let mut seen = BTreeSet::new();
    let interfaces = if_addrs::get_if_addrs().map_err(failed)?;
    let probes = interfaces.iter().filter(|i| active(i))
        .filter_map(|i| Some((i.ip(), i.index?)))
        .filter(|(ip, index)| seen.insert((*index, ip.is_ipv6())))
        .take(32)
        .map(|(ip, index)| probe(ip, index, &query));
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

async fn probe(ip: IpAddr, index: u32, query: &[u8]) -> io::Result<Answers> {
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
    let mut until = start + Duration::from_millis(800);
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
        for record in answers.services().into_iter().filter(is_matter) {
            let mut ask = |name: &str, types: [u16; 2]| {
                if asked.len() < 32 && asked.insert(name.to_ascii_lowercase()) {
                    for kind in types {
                        let _ = socket.send_to(&encode_mdns_query(&[name], kind, true), &target);
                    }
                }
            };
            if record.host.is_none() || record.txt.is_empty() {
                ask(&record.instance_name, [TYPE_SRV, TYPE_TXT]);
            }
            if let Some(host) = unresolved(&record, index) {
                ask(host, [TYPE_AAAA, TYPE_A]);
            }
        }
    }
    Ok(answers.services().into_iter().filter(is_matter).map(|r| (index, r)).collect())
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

fn is_matter(r: &MdnsServiceRecord) -> bool {
    r.service_type.eq_ignore_ascii_case(SERVICE) && r.ttl_secs != 0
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
    peers.sort_by_key(|peer| {
        let addr = peer.socket_addr();
        let priority = match addr.ip() {
            IpAddr::V6(ip) if ip.is_unique_local() => 0,
            IpAddr::V4(ip) if ip.is_private() => 1,
            _ => 2,
        };
        (priority, addr)
    });
    peers.dedup();
    peers.truncate(8);
    Ok(peers)
}

#[cfg(test)]
mod tests {
    use super::*;
    use if_addrs::{IfAddr, IfOperStatus, Ifv6Addr, Interface};
    use totem_matter::ids::{ProductId, VendorId};
    use totem_matter::onboarding::{Discriminator, ManualPairingCode};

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
            answers.ingest(&totem_adapter_discovery::mdns::encode_mdns_response(record)).unwrap();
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
