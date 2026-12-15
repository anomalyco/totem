//! Give each running plugin only the endpoints its manifest asks for. Discovery
//! stays on the hub's bus; a slow device delays only its own plugin's probes.
use std::collections::BTreeSet;
use std::net::IpAddr;
use std::sync::Arc;

use async_trait::async_trait;
use tokio::sync::watch;
use wrath_adapter_discovery::{CatalogRule, DiscoveryTransport};
use wrath_core::{Adapter, AdapterContext, AdapterManifest, CoreError};
use wrath_plugin_host::engine::{DiscoveryHandle, PluginAdapter};
use wrath_plugin_host::manifest::{Derived, Transport};

use crate::driver::{IntegrationSpec, Sightings};

pub(super) fn connect(
    adapter: PluginAdapter,
    spec: IntegrationSpec,
    derived: &Derived,
    sightings: watch::Receiver<Arc<Sightings>>,
) -> Arc<dyn Adapter> {
    let rules: Vec<_> = [
        (DiscoveryTransport::Mdns, spec.mdns),
        (DiscoveryTransport::Ssdp, spec.ssdp_st),
    ]
    .into_iter()
    .filter_map(|(transport, service)| {
        Some(CatalogRule {
            transport,
            service_type: Some(service?),
            adapter_id: spec.entry.id.clone(),
            display_name: spec.entry.name.clone(),
            rule_name: spec.entry.id.clone(),
            third_party: true,
            instance_prefix: None,
            properties_equals: Default::default(),
            properties_contains: Default::default(),
        })
    })
    .collect();
    if rules.is_empty() {
        return Arc::new(adapter);
    }
    let port = match (&derived.tcp, &derived.transport) {
        (Some(tcp), _) => tcp.port,
        (_, Transport::Udp { port } | Transport::LanHttp { port }) => *port,
        (_, Transport::CloudHttp { .. }) => return Arc::new(adapter),
    };
    let (inner, handle) = adapter.with_discovery_handle();
    Arc::new(Discovering {
        inner,
        handle,
        sightings,
        rules,
        port,
    })
}

struct Discovering {
    inner: PluginAdapter,
    handle: DiscoveryHandle,
    sightings: watch::Receiver<Arc<Sightings>>,
    rules: Vec<CatalogRule>,
    port: u16,
}

impl Discovering {
    fn endpoints(&self, sightings: &Sightings) -> BTreeSet<IpAddr> {
        sightings
            .values()
            .filter(|found| {
                // SSDP supplies the sender IP without a port. Never follow LOCATION.
                let port = found
                    .port
                    .or_else(|| (found.transport == DiscoveryTransport::Ssdp).then_some(self.port));
                port == Some(self.port)
                    && self.rules.iter().any(|rule| {
                        rule.matches(
                            found.transport,
                            &found.service_type,
                            &found.instance_name,
                            &found.properties,
                        )
                    })
            })
            .flat_map(|found| found.addresses.iter().filter_map(|ip| ip.parse().ok()))
            .collect()
    }

    async fn forward(&self) {
        let mut sightings = self.sightings.clone();
        let mut previous = BTreeSet::new();
        loop {
            let current = self.endpoints(&sightings.borrow_and_update());
            for &ip in current.difference(&previous) {
                // The host applies the manifest's LAN bounds and port check before probing.
                if let Err(error) = self.handle.on_discovered_endpoint(ip, self.port).await {
                    tracing::debug!(%error, "The plugin declined a discovered endpoint");
                }
            }
            // A lost fingerprint withdraws its endpoints unless another sighting
            // still covers them. The host owns health and polling of known devices.
            previous = current;
            if sightings.changed().await.is_err() {
                return;
            }
        }
    }
}

#[async_trait]
impl Adapter for Discovering {
    fn manifest(&self) -> &AdapterManifest {
        self.inner.manifest()
    }

    async fn run(
        &self,
        ctx: AdapterContext,
        shutdown: watch::Receiver<bool>,
    ) -> Result<(), CoreError> {
        let run = self.inner.run(ctx, shutdown);
        tokio::pin!(run);
        tokio::select! {
            result = &mut run => result,
            () = self.forward() => run.await,
        }
    }
}
