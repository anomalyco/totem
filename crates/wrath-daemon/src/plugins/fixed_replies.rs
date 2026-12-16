//! Some lights reply to a fixed port, even if the request came from an
//! ephemeral socket. Keep that listener alive exactly as long as the script.
//! Only the embedded package gets this route. Local overrides use the
//! ordinary single-port transport.
use async_trait::async_trait;
use std::net::{Ipv4Addr, SocketAddr};
use tokio::{net::UdpSocket, sync::watch};
use wrath_core::{Adapter, AdapterContext, AdapterManifest, CoreError};
use wrath_plugin_host::{manifest::DEFAULT_LAN_CIDRS, udp::MAX_DATAGRAM_BYTES, ScriptAdapter};

pub(super) struct FixedReplies(pub ScriptAdapter);

#[async_trait]
impl Adapter for FixedReplies {
    fn manifest(&self) -> &AdapterManifest {
        self.0.manifest()
    }

    async fn run(
        &self,
        ctx: AdapterContext,
        shutdown: watch::Receiver<bool>,
    ) -> Result<(), CoreError> {
        let relay = async {
            let local = UdpSocket::bind((Ipv4Addr::LOCALHOST, 4003)).await?;
            let lan = UdpSocket::bind((Ipv4Addr::UNSPECIFIED, 4002)).await?;
            forward(
                &local,
                &lan,
                "239.255.255.250:4001".parse().expect("scan address"),
                DEFAULT_LAN_CIDRS,
            )
            .await
        };
        tokio::pin!(relay);
        tokio::select! {
            biased;
            result = &mut relay => result.map_err(|e| CoreError::Adapter(format!("UDP discovery: {e}"))),
            result = self.0.run(ctx, shutdown) => result,
        }
    }
}

async fn forward(
    local: &UdpSocket,
    lan: &UdpSocket,
    group: SocketAddr,
    sources: &[&str],
) -> std::io::Result<()> {
    let mut destination = None;
    let mut scan = [0; 256];
    let mut reply = vec![0; MAX_DATAGRAM_BYTES];
    let ranges: Vec<_> = sources.iter().map(|s| s.to_string()).collect();
    loop {
        tokio::select! {
            result = local.recv_from(&mut scan) => {
                let (n, sender) = result?;
                if sender.ip() != Ipv4Addr::LOCALHOST || destination.is_some_and(|d| d != sender) {
                    continue;
                }
                if &scan[..n] != br#"{"msg":{"cmd":"scan","data":{"account_topic":"reserve"}}}"# {
                    continue;
                }
                destination = Some(sender);
                lan.send_to(&scan[..n], group).await?;
            }
            result = lan.recv_from(&mut reply[4..]) => {
                let (n, sender) = result?;
                let (Some(target), SocketAddr::V4(addr)) = (destination, sender) else { continue };
                if !wrath_core::ipv4_in_cidrs(*addr.ip(), &ranges) {
                    continue;
                }
                reply[..4].copy_from_slice(&addr.ip().octets());
                local.send_to(&reply[..4+n], target).await?;
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn only_a_scan_opens_the_fixed_reply_route() {
        let socket = || UdpSocket::bind((Ipv4Addr::LOCALHOST, 0));
        let (local, lan, script, light) =
            tokio::try_join!(socket(), socket(), socket(), socket()).unwrap();
        let address = local.local_addr().unwrap();
        let scan = br#"{"msg":{"cmd":"scan","data":{"account_topic":"reserve"}}}"#;
        let exchange = async {
            script.send_to(b"unrelated", address).await.unwrap();
            script.send_to(scan, address).await.unwrap();
            let mut data = [0; 128];
            let (n, source) = light.recv_from(&mut data).await.unwrap();
            assert_eq!(&data[..n], scan);
            assert_eq!(source, lan.local_addr().unwrap());
            light.send_to(b"reply", source).await.unwrap();
            let (n, source) = script.recv_from(&mut data).await.unwrap();
            assert_eq!(source, address);
            assert_eq!(&data[..n], b"\x7f\x00\x00\x01reply");
        };
        tokio::select! {
            result = forward(&local, &lan, light.local_addr().unwrap(), &["127.0.0.1/32"]) => panic!("{result:?}"),
            result = tokio::time::timeout(std::time::Duration::from_secs(2), exchange) => result.unwrap(),
        }
    }
}
