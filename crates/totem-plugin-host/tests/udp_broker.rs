//! The host's UDP broker: addresses only (no DNS), declared ranges and ports only, broadcast
//! only when declared, stale datagrams dropped before each send, replies only from the device.

use std::net::Ipv4Addr;
use std::sync::Arc;
use std::time::Duration;

use tokio::net::UdpSocket;
use totem_core::SandboxCapability;
use totem_plugin_host::udp::{UdpError, UdpLanBroker, UdpLanPolicy, MAX_DATAGRAM_BYTES};

const WAIT: Duration = Duration::from_millis(500);

fn policy(port: u16, broadcast: bool) -> UdpLanPolicy {
    UdpLanPolicy::from_capabilities(&[SandboxCapability::UdpLan {
        cidrs: vec!["127.0.0.0/8".to_string()],
        ports: vec![port],
        broadcast,
    }])
    .expect("a valid policy")
}

async fn broker(port: u16, broadcast: bool) -> UdpLanBroker {
    UdpLanBroker::bind_on(policy(port, broadcast), Ipv4Addr::LOCALHOST)
        .await
        .expect("binds")
}

/// A fake device: answers each datagram with `reply(datagram)`.
async fn device(reply: impl Fn(&[u8]) -> Vec<u8> + Send + 'static) -> Arc<UdpSocket> {
    let socket = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
    let serve = Arc::clone(&socket);
    tokio::spawn(async move {
        let mut buf = vec![0u8; 2048];
        while let Ok((n, from)) = serve.recv_from(&mut buf).await {
            let answer = reply(&buf[..n]);
            let _ = serve.send_to(&answer, from).await;
        }
    });
    socket
}

#[test]
fn a_policy_needs_one_udp_capability() {
    assert!(matches!(
        UdpLanPolicy::from_capabilities(&[]),
        Err(UdpError::NoCapability)
    ));
    assert!(
        UdpLanPolicy::from_capabilities(&[SandboxCapability::UdpLan {
            cidrs: vec!["169.254.0.0/16".to_string()],
            ports: vec![38899],
            broadcast: false,
        }])
        .is_err()
    );
}

#[tokio::test]
async fn names_ranges_and_ports_are_refused_before_anything_is_sent() {
    let b = broker(38899, false).await;
    for host in ["localhost", "example.com", "::1", "127.0.0.1:38899"] {
        let err = b.request(host, 38899, b"x", WAIT).await.unwrap_err();
        assert!(matches!(err, UdpError::NotAnAddress(_)), "{host}: {err:?}");
    }
    for host in [
        "10.0.0.1",
        "8.8.8.8",
        "169.254.169.254",
        "255.255.255.255",
        "0.0.0.0",
    ] {
        let err = b.request(host, 38899, b"x", WAIT).await.unwrap_err();
        assert!(matches!(err, UdpError::OutsideRanges(_)), "{host}: {err:?}");
    }
    let err = b.request("127.0.0.1", 9999, b"x", WAIT).await.unwrap_err();
    assert!(matches!(err, UdpError::PortNotDeclared(9999)), "{err:?}");
    let big = vec![0u8; MAX_DATAGRAM_BYTES + 1];
    let err = b.request("127.0.0.1", 38899, &big, WAIT).await.unwrap_err();
    assert!(matches!(err, UdpError::TooLarge), "{err:?}");
    let err = b.discover(38899, b"x", WAIT).await.unwrap_err();
    assert!(matches!(err, UdpError::BroadcastNotDeclared), "{err:?}");
}

#[tokio::test]
async fn a_request_gets_the_devices_reply() {
    let dev = device(|d| [b"re:".as_slice(), d].concat()).await;
    let port = dev.local_addr().unwrap().port();
    let b = broker(port, false).await;
    let reply = b
        .request("127.0.0.1", port, b"getPilot", WAIT)
        .await
        .unwrap();
    assert_eq!(reply, b"re:getPilot");
}

#[tokio::test]
async fn a_stale_datagram_queued_before_a_request_is_dropped_not_returned() {
    let dev = device(|_| b"fresh".to_vec()).await;
    let port = dev.local_addr().unwrap().port();
    let b = broker(port, false).await;
    // A late reply to an earlier question lands on the broker's socket before the next one.
    dev.send_to(b"stale", b.local_addr().unwrap())
        .await
        .unwrap();
    let queued = tokio::time::timeout(WAIT, b.queued())
        .await
        .expect("the stale datagram lands")
        .unwrap();
    assert_eq!(queued, dev.local_addr().unwrap());
    let reply = b
        .request("127.0.0.1", port, b"setPilot", WAIT)
        .await
        .unwrap();
    assert_eq!(reply, b"fresh");
    assert_eq!(b.drained(), 1);
}

#[tokio::test]
async fn a_reply_from_anyone_but_the_device_is_ignored() {
    let intruder = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
    let target: Arc<parking_lot::Mutex<Option<std::net::SocketAddr>>> = Arc::default();
    let (spoof, seen) = (Arc::clone(&intruder), Arc::clone(&target));
    let dev = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
    let serve = Arc::clone(&dev);
    tokio::spawn(async move {
        let mut buf = vec![0u8; 64];
        while let Ok((_, from)) = serve.recv_from(&mut buf).await {
            *seen.lock() = Some(from);
            // Someone else answers first, from another port.
            let _ = spoof.send_to(b"spoof", from).await;
            let _ = serve.send_to(b"real", from).await;
        }
    });
    let port = dev.local_addr().unwrap().port();
    let b = broker(port, false).await;
    let reply = b.request("127.0.0.1", port, b"q", WAIT).await.unwrap();
    assert_eq!(reply, b"real");
    assert!(target.lock().is_some());
}

#[tokio::test]
async fn a_silent_device_times_out() {
    let silent = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let port = silent.local_addr().unwrap().port();
    let b = broker(port, false).await;
    let err = b
        .request("127.0.0.1", port, b"q", Duration::from_millis(100))
        .await
        .unwrap_err();
    assert!(matches!(err, UdpError::Timeout(100)), "{err:?}");
}

#[tokio::test]
async fn discovery_collects_replies_from_declared_ports_only() {
    let dev = device(|_| b"hello".to_vec()).await;
    let port = dev.local_addr().unwrap().port();
    let b = broker(port, true)
        .await
        .with_broadcast_address(Ipv4Addr::LOCALHOST)
        .expect("an address inside the declared ranges");
    let found = b
        .discover(port, b"who", Duration::from_millis(200))
        .await
        .unwrap();
    assert_eq!(found, vec![(Ipv4Addr::LOCALHOST, b"hello".to_vec())]);

    let b = broker(port, true).await;
    assert!(matches!(
        b.with_broadcast_address(Ipv4Addr::new(8, 8, 8, 8)),
        Err(UdpError::OutsideRanges(_))
    ));
}
