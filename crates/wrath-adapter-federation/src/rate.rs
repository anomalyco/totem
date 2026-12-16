//! The hub owns the rate windows across all connections. The kernel already keys
//! buckets by (grant owner PrincipalId, limit), including inherited constraints.

use std::sync::{Arc, OnceLock};
use std::time::Instant;

use tokio::sync::{mpsc, oneshot};
use uuid::Uuid;
use wrath_adapter_sdk::wrath_core::{CoreError, KernelRateLimiter, PrincipalId, RateLimit};

struct Charge {
    limits: Vec<(PrincipalId, Uuid, RateLimit)>,
    reply: oneshot::Sender<Result<(), u64>>,
}

struct Owner {
    tx: mpsc::Sender<Charge>,
    task: tokio::task::JoinHandle<()>,
}

impl Drop for Owner {
    fn drop(&mut self) {
        self.task.abort();
    }
}

/// Clones submit to the same owner. Start it lazily on the first constrained
/// Fact, so constructing a router does not require a running Tokio runtime.
#[derive(Clone, Default)]
pub struct PeerRateLimits(Arc<OnceLock<Owner>>);

impl PeerRateLimits {
    pub(crate) async fn charge(
        &self,
        limits: Vec<(PrincipalId, Uuid, RateLimit)>,
    ) -> Result<(), CoreError> {
        if limits.is_empty() {
            return Ok(());
        }
        let owner = self.0.get_or_init(|| {
            let (tx, mut rx) = mpsc::channel::<Charge>(128);
            let task = tokio::spawn(async move {
                let mut limiter = KernelRateLimiter::default();
                let clock = Instant::now();
                while let Some(charge) = rx.recv().await {
                    let now_ns = u64::try_from(clock.elapsed().as_nanos()).unwrap_or(u64::MAX);
                    let result = limiter.check_and_record_all(&charge.limits, now_ns);
                    let _ = charge.reply.send(result);
                }
            });
            Owner { tx, task }
        });
        let (reply, decision) = oneshot::channel();
        let unavailable = || CoreError::Denied("peer rate limiter unavailable".into());
        owner
            .tx
            .send(Charge { limits, reply })
            .await
            .map_err(|_| unavailable())?;
        decision
            .await
            .map_err(|_| unavailable())?
            .map_err(|retry_after_ms| CoreError::RateLimited { retry_after_ms })
    }
}
