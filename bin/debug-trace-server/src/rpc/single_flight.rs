//! Cancellation-safe single-flight coalescing for cacheable trace execution.
//!
//! Multiple concurrent `debug_traceBlock*`, `trace_block`, or `debug_traceTransaction` calls for
//! the same `(resource, block_hash, variant)` share a single blocking EVM replay and JSON
//! serialization, handing every coalesced waiter the resulting `RawJson` (`Arc<Box<RawValue>>`)
//! directly — even when `ResponseCache` is disabled, evicted, or smaller than the entry. Each
//! active caller increments the flight's waiter count; dropping a caller future decrements it and
//! trips the shared cancellation flag only when the final waiter drops before completion.

use std::{
    future::Future,
    sync::{
        Arc, Mutex,
        atomic::{AtomicU64, Ordering},
    },
};

use dashmap::{DashMap, mapref::entry::Entry};
use tokio::sync::watch;
use tokio_util::sync::CancellationToken;

use crate::{
    metrics::SingleFlightMetrics,
    raw_json::RawJson,
    response_cache::ResponseCacheKey,
    tracing_executor::{TraceAbort, TraceError},
};

/// Single-flight key for cacheable block and transaction trace requests.
pub(crate) type TraceFlightKey = ResponseCacheKey;

/// Cloneable projection of [`TraceError`] shared across coalesced waiters.
#[derive(Debug, Clone)]
pub(crate) enum SharedTraceError {
    /// Block data failed to replay (triggers idempotent block-data cache eviction).
    Data(String),
    /// Request-attributable failure (invalid config, oversized response, serialization).
    Request(String),
    /// Bounded abort (call frames, logs, struct-log bytes, timeout, or cancel).
    Aborted(TraceAbort),
    /// Unexpected worker panic or abnormal termination.
    Internal(String),
}

impl From<TraceError> for SharedTraceError {
    fn from(err: TraceError) -> Self {
        match err {
            TraceError::Data(e) => Self::Data(e.to_string()),
            TraceError::Request(msg) => Self::Request(msg),
            TraceError::Aborted(abort) => Self::Aborted(abort),
            TraceError::Panic(msg) => Self::Internal(msg),
        }
    }
}

impl From<TraceAbort> for SharedTraceError {
    fn from(abort: TraceAbort) -> Self {
        Self::Aborted(abort)
    }
}

/// Shared outcome broadcast to every waiter attached to an in-flight trace.
pub(crate) type TraceOutcome = Result<RawJson, SharedTraceError>;

type FlightMap = DashMap<TraceFlightKey, Arc<InFlightTrace>>;

/// Mutable lifecycle state for one in-flight trace execution.
struct FlightState {
    waiters: usize,
    done: bool,
    cancel: CancellationToken,
}

struct InFlightTrace {
    state: Mutex<FlightState>,
    /// Worker CPU nanoseconds not yet claimed by any returning waiter; stored before the
    /// `watch` result is published and swapped to `0` by the first live waiter to wake.
    cpu_unclaimed: AtomicU64,
    result_rx: watch::Receiver<Option<TraceOutcome>>,
    #[cfg(test)]
    waiter_changed: tokio::sync::Notify,
}

impl InFlightTrace {
    /// Creates a flight with its initiator as the sole waiter, plus the sender that publishes
    /// its outcome.
    fn start() -> (Arc<Self>, watch::Sender<Option<TraceOutcome>>) {
        let (tx, rx) = watch::channel(None);
        let flight = Arc::new(Self {
            state: Mutex::new(FlightState {
                waiters: 1,
                done: false,
                cancel: CancellationToken::new(),
            }),
            cpu_unclaimed: AtomicU64::new(0),
            result_rx: rx,
            #[cfg(test)]
            waiter_changed: tokio::sync::Notify::new(),
        });
        (flight, tx)
    }

    fn state(&self) -> std::sync::MutexGuard<'_, FlightState> {
        self.state.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// Attaches one more waiter, unless the flight already lost its last waiter and was
    /// cancelled (a new caller then starts a fresh flight instead).
    fn try_join(&self) -> bool {
        let joined = {
            let mut state = self.state();
            let live = state.waiters > 0 && !state.cancel.is_cancelled();
            state.waiters += usize::from(live);
            live
        };
        #[cfg(test)]
        if joined {
            self.waiter_changed.notify_waiters();
        }
        joined
    }
}

/// RAII handle on a flight, held by each waiter and by the runner task.
///
/// A waiter's drop decrements the waiter count and, only if it was the final active waiter
/// before completion, cancels the shared execution. The runner's drop (normal completion or
/// unwind) marks the flight done. Either way a finished or cancelled flight leaves the map.
struct FlightGuard {
    map: Arc<FlightMap>,
    key: TraceFlightKey,
    flight: Arc<InFlightTrace>,
    runner: bool,
}

impl Drop for FlightGuard {
    fn drop(&mut self) {
        let cancel = {
            let mut state = self.flight.state();
            if self.runner {
                state.done = true;
                None
            } else {
                state.waiters = state.waiters.saturating_sub(1);
                (state.waiters == 0 && !state.done).then(|| state.cancel.clone())
            }
        };
        #[cfg(test)]
        if !self.runner {
            self.flight.waiter_changed.notify_waiters();
        }
        // Never hold `flight.state` while cancelling or touching `DashMap` to preserve a single
        // lock order.
        if let Some(cancel) = &cancel {
            cancel.cancel();
        }
        if self.runner || cancel.is_some() {
            self.map.remove_if(&self.key, |_, existing| Arc::ptr_eq(existing, &self.flight));
        }
    }
}

/// Result returned to a caller from [`TraceSingleFlight::execute`].
pub(crate) struct FlightReply {
    /// Computed trace JSON or shared error.
    pub(crate) outcome: TraceOutcome,
    /// Off-thread CPU nanoseconds reported by the blocking worker, claimed once by whichever
    /// live waiter wakes first (on both success and failure).
    pub(crate) cpu_ns: u64,
    /// `true` if this caller coalesced onto an existing in-flight execution.
    #[cfg(test)]
    pub(crate) coalesced: bool,
}

/// Process-wide single-flight map for cacheable block and transaction trace executions.
#[derive(Clone, Default)]
pub(crate) struct TraceSingleFlight {
    in_flight: Arc<FlightMap>,
}

impl TraceSingleFlight {
    /// Joins an active in-flight trace for `key` or spawns a new shared execution via `start`.
    ///
    /// `start` is invoked only for the initiator and receives a shared [`CancellationToken`].
    /// The returned future is spawned onto Tokio so disconnecting the initiator never drops
    /// the shared work while other waiters remain attached.
    pub(crate) async fn execute<F, Fut>(&self, key: TraceFlightKey, start: F) -> FlightReply
    where
        F: FnOnce(CancellationToken) -> Fut,
        Fut: Future<Output = (TraceOutcome, u64)> + Send + 'static,
    {
        let (flight, publish) = match self.in_flight.entry(key) {
            Entry::Occupied(entry) if entry.get().try_join() => (Arc::clone(entry.get()), None),
            entry => {
                let (flight, publish) = InFlightTrace::start();
                entry.insert(Arc::clone(&flight));
                (flight, Some(publish))
            }
        };
        let guard = |runner| FlightGuard {
            map: Arc::clone(&self.in_flight),
            key,
            flight: Arc::clone(&flight),
            runner,
        };
        let waiter = guard(false);
        #[cfg(test)]
        let coalesced = publish.is_none();

        if let Some(publish) = publish {
            SingleFlightMetrics::new_for_type("new").record();
            let runner = guard(true);
            let fut = start(flight.state().cancel.clone());
            tokio::spawn(async move {
                let (outcome, cpu_ns) = fut.await;
                runner.flight.cpu_unclaimed.store(cpu_ns, Ordering::Release);
                let _ = publish.send(Some(outcome));
                drop(runner);
            });
        } else {
            SingleFlightMetrics::new_for_type("coalesced").record();
        }

        let mut rx = flight.result_rx.clone();
        let outcome = match rx.wait_for(Option::is_some).await {
            Ok(published) => published.clone().expect("wait_for guarantees Some"),
            Err(_) => Err(SharedTraceError::Internal(
                "trace execution task terminated unexpectedly".to_string(),
            )),
        };
        let cpu_ns = flight.cpu_unclaimed.swap(0, Ordering::AcqRel);
        drop(waiter);

        FlightReply {
            outcome,
            cpu_ns,
            #[cfg(test)]
            coalesced,
        }
    }

    #[cfg(test)]
    fn active_flights(&self) -> usize {
        self.in_flight.len()
    }

    /// Waits deterministically until the in-flight entry for `key` reaches `expected` waiters;
    /// the entry must exist, so a flight removed early fails the test instead of hanging it.
    #[cfg(test)]
    async fn wait_for_waiters(&self, key: &TraceFlightKey, expected: usize) {
        let flight = self.in_flight.get(key).map(|entry| Arc::clone(entry.value()));
        let flight = flight.expect("flight must still be in flight");
        loop {
            let notified = flight.waiter_changed.notified();
            tokio::pin!(notified);
            notified.as_mut().enable();
            let waiters = flight.state().waiters;
            if waiters == expected {
                return;
            }
            assert!(waiters > 0, "flight lost every waiter while waiting for {expected}");
            notified.await;
        }
    }
}

#[cfg(test)]
mod tests {
    use alloy_primitives::B256;
    use tokio::{sync::oneshot, task::JoinHandle};

    use super::*;
    use crate::response_cache::{CachedResource, ResponseVariant};

    fn test_key(byte: u8) -> TraceFlightKey {
        TraceFlightKey::new(
            CachedResource::DebugTraceTransaction(B256::from([byte.wrapping_add(1); 32])),
            B256::from([byte; 32]),
            ResponseVariant::Default,
        )
    }

    fn json(value: serde_json::Value) -> TraceOutcome {
        Ok(RawJson::try_new(&value).unwrap())
    }

    /// Spawns the initiating caller for `key` running `trace`, returning once the flight
    /// exists, together with the flight's shared cancellation token.
    async fn spawn_initiator<Fut>(
        sf: &TraceSingleFlight,
        key: TraceFlightKey,
        trace: impl FnOnce(CancellationToken) -> Fut + Send + 'static,
    ) -> (JoinHandle<FlightReply>, CancellationToken)
    where
        Fut: Future<Output = (TraceOutcome, u64)> + Send + 'static,
    {
        let (token_tx, token_rx) = oneshot::channel();
        let sf = sf.clone();
        let handle = tokio::spawn(async move {
            sf.execute(key, move |cancel| {
                let _ = token_tx.send(cancel.clone());
                trace(cancel)
            })
            .await
        });
        (handle, token_rx.await.expect("initiator started"))
    }

    /// Spawns a caller that must coalesce onto the running flight for `key`, returning once
    /// the flight counts `waiters` attached callers.
    async fn spawn_joiner(
        sf: &TraceSingleFlight,
        key: TraceFlightKey,
        waiters: usize,
    ) -> JoinHandle<FlightReply> {
        let joiner = sf.clone();
        let handle = tokio::spawn(async move {
            joiner.execute(key, |_| async { unreachable!("must coalesce") }).await
        });
        sf.wait_for_waiters(&key, waiters).await;
        handle
    }

    /// Concurrent callers share one execution, receive the same response bytes, and claim the
    /// worker's CPU time exactly once across the coalesced group.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn concurrent_callers_coalesce_onto_one_execution() {
        let sf = TraceSingleFlight::default();
        let key = test_key(1);
        let (gate_tx, gate_rx) = oneshot::channel::<()>();
        let (t1, _) = spawn_initiator(&sf, key, move |_| async move {
            let _ = gate_rx.await;
            (json(serde_json::json!({"ok": true})), 42)
        })
        .await;
        let t2 = spawn_joiner(&sf, key, 2).await;
        gate_tx.send(()).unwrap();

        let (r1, r2) = (t1.await.unwrap(), t2.await.unwrap());
        assert!(!r1.coalesced && r2.coalesced);
        assert_eq!(r1.cpu_ns + r2.cpu_ns, 42, "worker CPU must be attributed once, not doubled");
        assert!(r1.cpu_ns == 0 || r2.cpu_ns == 0);
        assert!(r1.outcome.unwrap().shares_bytes_with(&r2.outcome.unwrap()));
        assert_eq!(sf.active_flights(), 0);
    }

    /// Dropping the initiator while another waiter is active must NOT cancel the shared
    /// execution; the remaining waiter receives both the completed trace and its CPU time.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn dropping_initiator_does_not_cancel_while_second_waiter_is_active() {
        let sf = TraceSingleFlight::default();
        let key = test_key(2);
        let (gate_tx, gate_rx) = oneshot::channel::<()>();
        let (t1, _) = spawn_initiator(&sf, key, move |cancel| async move {
            let _ = gate_rx.await;
            (json(serde_json::json!({"cancelled": cancel.is_cancelled()})), 77)
        })
        .await;
        let t2 = spawn_joiner(&sf, key, 2).await;

        // Disconnect the initiator while t2 is still waiting, then release the runner.
        t1.abort();
        let _ = t1.await;
        sf.wait_for_waiters(&key, 1).await;
        gate_tx.send(()).unwrap();

        let r2 = t2.await.unwrap();
        assert_eq!(r2.outcome.unwrap().as_str(), r#"{"cancelled":false}"#);
        assert_eq!(r2.cpu_ns, 77, "surviving waiter must inherit CPU attribution");
        assert_eq!(sf.active_flights(), 0);
    }

    /// Dropping the last remaining waiter trips cancellation and clears the flight map so a
    /// subsequent request starts fresh; dropping any earlier waiter does not.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn dropping_last_waiter_cancels_shared_execution() {
        let sf = TraceSingleFlight::default();
        let key = test_key(3);
        let (t1, cancel) = spawn_initiator(&sf, key, |cancel| async move {
            cancel.cancelled().await;
            (Err(SharedTraceError::Aborted(TraceAbort::Cancelled)), 0)
        })
        .await;
        let t2 = spawn_joiner(&sf, key, 2).await;

        t1.abort();
        let _ = t1.await;
        sf.wait_for_waiters(&key, 1).await;
        assert!(!cancel.is_cancelled(), "must not cancel while the second waiter is alive");

        // Cancellation fires synchronously in the final waiter's drop.
        t2.abort();
        let _ = t2.await;
        assert!(cancel.is_cancelled(), "dropping the final waiter must trip cancellation");
        assert_eq!(sf.active_flights(), 0);
    }

    /// Worker CPU spent on a failing single-flight trace is still returned to the caller so
    /// error paths do not lose off-thread CPU attribution.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn error_outcome_still_returns_worker_cpu() {
        let sf = TraceSingleFlight::default();
        let abort = TraceAbort::CallFrameLimit { limit: 10 };
        let expected = abort.clone();
        let reply = sf
            .execute(
                test_key(4),
                |_| async move { (Err(SharedTraceError::Aborted(abort)), 123_456) },
            )
            .await;
        assert!(matches!(reply.outcome, Err(SharedTraceError::Aborted(got)) if got == expected));
        assert_eq!(reply.cpu_ns, 123_456);
        assert_eq!(sf.active_flights(), 0);
    }
}
