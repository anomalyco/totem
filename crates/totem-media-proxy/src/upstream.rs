//! Hardened upstream client for camera connections.
//!
//! Three properties are load-bearing:
//!
//! - `redirect::Policy::none()`: a `302` to another origin (for example a metadata endpoint)
//!   is returned to the caller as a redirect status and never followed.
//! - A custom [`Resolve`] implementation re-checks every resolved address against the
//!   [`EgressPolicy`] at connect time, so a hostname that resolved to a permitted address when
//!   it was registered cannot resolve to a forbidden one at connect time (DNS rebinding).
//! - `no_proxy()`: an environment proxy must not receive a camera URL and bypass the checks.
//!
//! Transport errors are reported through `reqwest::Error::without_url()` by the caller so an
//! upstream URL (which may carry a private query token) never reaches a log or a client.

use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;

use reqwest::dns::{Addrs, Name, Resolve, Resolving};
use totem_adapter_sdk::EgressPolicy;

type BoxError = Box<dyn std::error::Error + Send + Sync>;

/// DNS resolver that enforces the egress policy on every resolved address.
struct EgressValidatingResolver {
    policy: Arc<EgressPolicy>,
}

impl Resolve for EgressValidatingResolver {
    fn resolve(&self, name: Name) -> Resolving {
        let policy = Arc::clone(&self.policy);
        let host = name.as_str().to_string();
        Box::pin(async move {
            let addrs = match tokio::net::lookup_host((host.as_str(), 0)).await {
                Ok(addrs) => addrs.collect::<Vec<SocketAddr>>(),
                Err(err) => return Err(Box::new(err) as BoxError),
            };
            if addrs.is_empty() {
                return Err(Box::new(std::io::Error::new(
                    std::io::ErrorKind::AddrNotAvailable,
                    "host resolved to no addresses",
                )) as BoxError);
            }
            let ips: Vec<IpAddr> = addrs.iter().map(SocketAddr::ip).collect();
            if let Err(err) = policy.check_host_and_ips(&host, &ips) {
                return Err(Box::new(err) as BoxError);
            }
            let boxed: Addrs = Box::new(addrs.into_iter());
            Ok(boxed)
        })
    }
}

/// Builds the streaming client used for every upstream camera connection.
pub(crate) fn build_upstream_client(
    policy: Arc<EgressPolicy>,
    connect_timeout: Duration,
) -> Result<reqwest::Client, reqwest::Error> {
    reqwest::Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .no_proxy()
        .tcp_nodelay(true)
        .connect_timeout(connect_timeout)
        .user_agent(concat!("totem-media-proxy/", env!("CARGO_PKG_VERSION")))
        .dns_resolver(Arc::new(EgressValidatingResolver { policy }))
        .build()
}
