//! GENA lease lifecycle. Each speaker service has one slot, including while its
//! request is in flight. Only the owner changes a slot or accepts its events.

use std::sync::Arc;
use std::time::Duration;

use tokio::task::JoinSet;
use tokio::time::Instant;
use wrath_adapter_sdk::error::{SdkError, SdkResult};

use super::{algebra, gena, Shell, SoapService};

struct Lease {
    speaker: String,
    service: SoapService,
    grant: Option<gena::Subscription>,
    last_seq: Option<u32>,
    // None while a request for this slot is in flight.
    renew_at: Option<Instant>,
}

impl Lease {
    fn complete(&mut self, grant: Option<gena::Subscription>) {
        if self.grant.as_ref().map(|g| &g.sid) != grant.as_ref().map(|g| &g.sid) {
            self.last_seq = None;
        }
        let delay = match &grant {
            Some(grant) => {
                let secs = grant
                    .timeout_secs
                    .unwrap_or(gena::DEFAULT_SUBSCRIPTION_TIMEOUT_SECS);
                Duration::from_secs(secs) / 2
            }
            // A refused or lost renewal invalidates the SID. Try a new
            // callback immediately, then space out failed fresh attempts.
            None if self.grant.is_some() => Duration::ZERO,
            None => Duration::from_secs(30),
        };
        self.grant = grant;
        let now = Instant::now();
        self.renew_at = Some(now.checked_add(delay).unwrap_or_else(|| {
            now + Duration::from_secs(gena::DEFAULT_SUBSCRIPTION_TIMEOUT_SECS / 2)
        }));
    }
}

#[derive(Default)]
pub(super) struct Subscriptions {
    leases: Vec<Lease>,
    callback: String,
    requests: JoinSet<(usize, SdkResult<gena::Subscription>)>,
}

impl Subscriptions {
    pub(super) fn start(&mut self, shell: &Arc<Shell>, port: u16) {
        if !shell.config.subscribe_events {
            return;
        }
        self.callback = shell.config.callback_url(port);
        for speaker in shell.endpoints.keys() {
            for service in [
                SoapService::AvTransport,
                SoapService::RenderingControl,
                SoapService::ZoneGroupTopology,
            ] {
                self.leases.push(Lease {
                    speaker: speaker.clone(),
                    service,
                    grant: None,
                    last_seq: None,
                    renew_at: Some(Instant::now()),
                });
            }
        }
        self.launch_due(shell);
    }

    fn launch_due(&mut self, shell: &Arc<Shell>) {
        let now = Instant::now();
        for (index, lease) in self.leases.iter_mut().enumerate() {
            if lease.renew_at.is_none_or(|at| at > now) {
                continue;
            }
            lease.renew_at = None;
            let shell = Arc::clone(shell);
            let speaker = lease.speaker.clone();
            let service = lease.service;
            let callback = self.callback.clone();
            let sid = lease.grant.as_ref().map(|grant| grant.sid.clone());
            self.requests.spawn(async move {
                let grant = subscribe(&shell, &speaker, service, &callback, sid.as_deref()).await;
                (index, grant)
            });
        }
    }

    pub(super) fn initialized(&self) -> bool {
        self.leases
            .iter()
            .all(|lease| lease.grant.is_some() || lease.renew_at.is_some())
    }

    pub(super) fn lookup(&mut self, sid: &str) -> Option<(&str, &mut Option<u32>)> {
        let lease = self
            .leases
            .iter_mut()
            .find(|lease| lease.grant.as_ref().is_some_and(|grant| grant.sid == sid))?;
        Some((&lease.speaker, &mut lease.last_seq))
    }

    /// May be cancelled by another owner branch. Timers are absolute, and the
    /// requests live in the set until their results have been applied.
    pub(super) async fn update(&mut self, shell: &Arc<Shell>) -> SdkResult<usize> {
        loop {
            let deadline = self.leases.iter().filter_map(|lease| lease.renew_at).min();
            tokio::select! {
                _ = async {
                    match deadline {
                        Some(at) => tokio::time::sleep_until(at).await,
                        None => std::future::pending().await,
                    }
                } => {
                    self.launch_due(shell);
                }
                Some(result) = self.requests.join_next() => {
                    let (index, result) = result.map_err(|err| SdkError::Protocol(err.to_string()))?;
                    self.leases[index].complete(result.ok());
                    return Ok(self.leases.iter().filter(|lease| lease.grant.is_some()).count());
                }
            }
        }
    }

    pub(super) async fn unsubscribe_all(&mut self, shell: &Arc<Shell>) {
        self.requests.shutdown().await;
        let mut cancellations = JoinSet::new();
        for lease in self.leases.drain(..) {
            let Some(grant) = lease.grant else { continue };
            let Ok(endpoint) = shell.endpoint(&lease.speaker) else {
                continue;
            };
            let Ok(url) = endpoint.control_url(lease.service.event_path()) else {
                continue;
            };
            let Ok(headers) = gena::unsubscribe_headers(&grant.sid) else {
                continue;
            };
            let Ok(method) = reqwest::Method::from_bytes(b"UNSUBSCRIBE") else {
                continue;
            };
            let mut request = shell.client.request(method, url);
            for (name, value) in headers {
                request = request.header(name, value);
            }
            cancellations.spawn(request.send());
        }
        while cancellations.join_next().await.is_some() {}
    }
}

async fn subscribe(
    shell: &Shell,
    speaker: &str,
    service: SoapService,
    callback: &str,
    sid: Option<&str>,
) -> SdkResult<gena::Subscription> {
    let endpoint = shell.endpoint(speaker)?;
    shell
        .policy
        .check_host_only(&endpoint.host)
        .map_err(|err| SdkError::EgressDenied(err.to_string()))?;
    let url = endpoint.control_url(service.event_path())?;
    let headers = match sid {
        Some(sid) => gena::renew_headers(sid),
        None => gena::subscribe_headers(callback, gena::DEFAULT_SUBSCRIPTION_TIMEOUT_SECS),
    }
    .map_err(algebra)?;

    let method = reqwest::Method::from_bytes(b"SUBSCRIBE")
        .map_err(|err| SdkError::Protocol(err.to_string()))?;
    let mut request = shell.client.request(method, &url);
    for (name, value) in headers {
        request = request.header(name, value);
    }
    let response = request
        .send()
        .await
        .map_err(|err| SdkError::HttpTransport(err.without_url().to_string()))?;
    if !response.status().is_success() {
        return Err(SdkError::HttpStatus {
            status: response.status().as_u16(),
            detail: "subscribe refused".to_owned(),
        });
    }
    let headers: Vec<_> = response
        .headers()
        .iter()
        .map(|(name, value)| {
            (
                name.as_str().to_owned(),
                value.to_str().unwrap_or_default().to_owned(),
            )
        })
        .collect();
    gena::parse_subscribe_response(&headers).map_err(algebra)
}
