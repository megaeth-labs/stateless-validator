//! Cancellation-safe single-flight coalescing for cacheable trace execution.

use std::{
    future::Future,
    pin::Pin,
    sync::{
        Arc, Weak,
        atomic::{AtomicU64, Ordering},
    },
};

use dashmap::{DashMap, mapref::entry::Entry};
use futures::future::{FutureExt, Shared};
use tokio_util::sync::CancellationToken;

use crate::{
    metrics::SingleFlightMetrics, raw_json::RawJson, response_cache::ResponseCacheKey,
    tracing_executor::TraceError,
};

pub(crate) type TraceFlightKey = ResponseCacheKey;
pub(crate) type TraceOutcome = Result<RawJson, Arc<TraceError>>;

type SharedFlightFuture = Shared<Pin<Box<dyn Future<Output = TraceOutcome> + Send>>>;
type FlightMap = DashMap<TraceFlightKey, InFlightTrace>;

struct FlightCancel {
    cancel: CancellationToken,
    map: Arc<FlightMap>,
    key: TraceFlightKey,
    id: Arc<AtomicU64>,
}

impl Drop for FlightCancel {
    fn drop(&mut self) {
        self.cancel.cancel();
        self.map.remove_if(&self.key, |_, f| f.same_flight(&self.id));
    }
}

struct InFlightTrace {
    fut: SharedFlightFuture,
    cpu_unclaimed: Arc<AtomicU64>,
    keep_alive: Weak<FlightCancel>,
}

impl InFlightTrace {
    fn try_join(&self) -> Option<(SharedFlightFuture, Arc<AtomicU64>, Arc<FlightCancel>)> {
        let guard = self.keep_alive.upgrade()?;
        Some((self.fut.clone(), Arc::clone(&self.cpu_unclaimed), guard))
    }

    fn same_flight(&self, id: &Arc<AtomicU64>) -> bool {
        Arc::ptr_eq(&self.cpu_unclaimed, id)
    }

    #[cfg(test)]
    fn waiters(&self) -> usize {
        self.keep_alive.strong_count()
    }
}

/// Process-wide single-flight map for cacheable block and transaction trace executions.
#[derive(Clone, Default)]
pub(crate) struct TraceSingleFlight {
    in_flight: Arc<FlightMap>,
}

impl TraceSingleFlight {
    /// Joins an active flight for `key` or starts one via `start`, returning `(outcome, cpu_ns)`
    /// where `cpu_ns` is attributed once across coalesced waiters.
    pub(crate) async fn execute<F, Fut>(&self, key: TraceFlightKey, start: F) -> (TraceOutcome, u64)
    where
        F: FnOnce(CancellationToken) -> Fut,
        Fut: Future<Output = (TraceOutcome, u64)> + Send + 'static,
    {
        let (fut, cpu_unclaimed, _keep_alive, coalesced) = match self.in_flight.entry(key) {
            Entry::Occupied(entry) if let Some((f, c, g)) = entry.get().try_join() => {
                (f, c, g, true)
            }
            entry => {
                let cancel = CancellationToken::new();
                let cpu_unclaimed = Arc::new(AtomicU64::new(0));
                let guard = Arc::new(FlightCancel {
                    cancel: cancel.clone(),
                    map: Arc::clone(&self.in_flight),
                    key,
                    id: Arc::clone(&cpu_unclaimed),
                });
                let (map, cpu_ref) = (Arc::clone(&self.in_flight), Arc::clone(&cpu_unclaimed));
                let work = start(cancel);
                let fut: SharedFlightFuture = async move {
                    let (outcome, cpu_ns) = work.await;
                    cpu_ref.store(cpu_ns, Ordering::Release);
                    map.remove_if(&key, |_, f| f.same_flight(&cpu_ref));
                    outcome
                }
                .boxed()
                .shared();
                entry.insert(InFlightTrace {
                    fut: fut.clone(),
                    cpu_unclaimed: Arc::clone(&cpu_unclaimed),
                    keep_alive: Arc::downgrade(&guard),
                });
                (fut, cpu_unclaimed, guard, false)
            }
        };
        SingleFlightMetrics::new_for_type(if coalesced { "coalesced" } else { "new" }).record();
        let outcome = fut.await;
        let cpu_ns = cpu_unclaimed.swap(0, Ordering::AcqRel);
        (outcome, cpu_ns)
    }

    #[cfg(test)]
    async fn wait_for_waiters(&self, key: &TraceFlightKey, expected: usize) {
        while self.in_flight.get(key).is_none_or(|e| e.waiters() != expected) {
            tokio::task::yield_now().await;
        }
    }
}

#[cfg(test)]
mod tests {
    use alloy_primitives::B256;
    use tokio::sync::oneshot;

    use super::*;
    use crate::{
        response_cache::{CachedResource, ResponseVariant},
        tracing_executor::TraceAbort,
    };

    fn key(b: u8) -> TraceFlightKey {
        TraceFlightKey::new(
            CachedResource::DebugTraceTransaction(B256::from([b + 1; 32])),
            B256::from([b; 32]),
            ResponseVariant::Default,
        )
    }

    fn join(
        sf: &TraceSingleFlight,
        k: TraceFlightKey,
    ) -> tokio::task::JoinHandle<(TraceOutcome, u64)> {
        let sf = sf.clone();
        tokio::spawn(
            async move { sf.execute(k, |_| async { unreachable!("must coalesce") }).await },
        )
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn coalescing_cpu_attribution_and_last_waiter_cancellation() {
        let sf = TraceSingleFlight::default();

        // 1. Concurrent callers coalesce, share RawJson bytes, and claim CPU once.
        let (k1, (s_tx, s_rx), (g_tx, g_rx)) = (key(1), oneshot::channel(), oneshot::channel());
        let t1 = tokio::spawn({
            let sf = sf.clone();
            async move {
                sf.execute(k1, move |_| async move {
                    let _ = s_tx.send(());
                    let _ = g_rx.await;
                    (Ok(RawJson::try_new(&serde_json::json!({"ok": true})).unwrap()), 42)
                })
                .await
            }
        });
        s_rx.await.unwrap();
        let t2 = join(&sf, k1);
        sf.wait_for_waiters(&k1, 2).await;
        g_tx.send(()).unwrap();
        let ((o1, c1), (o2, c2)) = (t1.await.unwrap(), t2.await.unwrap());
        assert!(
            c1 + c2 == 42 && (c1 == 0 || c2 == 0) && o1.unwrap().shares_bytes_with(&o2.unwrap())
        );

        // 2. Dropping the initiator keeps running for surviving waiter, which inherits CPU.
        let (k2, (tok_tx, tok_rx), (g_tx, g_rx)) = (key(2), oneshot::channel(), oneshot::channel());
        let t1 = tokio::spawn({
            let sf = sf.clone();
            async move {
                sf.execute(k2, move |c| {
                    let _ = tok_tx.send(c.clone());
                    async move {
                        let _ = g_rx.await;
                        (Ok(RawJson::try_new(&c.is_cancelled()).unwrap()), 77)
                    }
                })
                .await
            }
        });
        let cancel2 = tok_rx.await.unwrap();
        let t2 = join(&sf, k2);
        sf.wait_for_waiters(&k2, 2).await;
        t1.abort();
        let _ = t1.await;
        sf.wait_for_waiters(&k2, 1).await;
        assert!(!cancel2.is_cancelled());
        g_tx.send(()).unwrap();
        let (o2, c2) = t2.await.unwrap();
        assert_eq!((o2.unwrap().as_str(), c2), ("false", 77));

        // 3. Dropping the final waiter cancels the token and cleans the map.
        let (k3, (tok_tx, tok_rx)) = (key(3), oneshot::channel());
        let t1 = tokio::spawn({
            let sf = sf.clone();
            async move {
                sf.execute(k3, move |c| {
                    let _ = tok_tx.send(c.clone());
                    async move {
                        c.cancelled().await;
                        (Err(Arc::new(TraceAbort::Cancelled.into())), 0)
                    }
                })
                .await
            }
        });
        let cancel3 = tok_rx.await.unwrap();
        t1.abort();
        let _ = t1.await;
        assert!(cancel3.is_cancelled() && sf.in_flight.is_empty());

        // 4. Error outcomes still return worker CPU.
        let (out, cpu) = sf
            .execute(key(4), |_| async {
                (Err(Arc::new(TraceAbort::CallFrameLimit { limit: 10 }.into())), 99)
            })
            .await;
        assert!(
            matches!(
                out.unwrap_err().as_ref(),
                TraceError::Aborted(TraceAbort::CallFrameLimit { limit: 10 })
            ) && cpu == 99
        );
    }
}
