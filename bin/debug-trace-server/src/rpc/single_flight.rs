//! Cancellation-safe single-flight coalescing for transaction trace execution.
//!
//! Multiple concurrent `debug_traceTransaction` calls for the same `(block_hash, tx_hash, variant)`
//! share a single blocking EVM replay and JSON serialization. Each active caller increments the
//! flight's waiter count; dropping a caller future decrements it and trips the shared cancellation
//! flag only when the final waiter drops before completion.

use std::{
    future::Future,
    sync::{
        Arc, Mutex,
        atomic::{AtomicU64, Ordering},
    },
};

use alloy_primitives::B256;
use dashmap::{DashMap, mapref::entry::Entry};
use tokio::sync::watch;
use tokio_util::sync::CancellationToken;

use crate::{
    metrics::SingleFlightMetrics,
    raw_json::RawJson,
    response_cache::ResponseVariant,
    tracing_executor::{TraceAbort, TraceError},
};

/// Single-flight key for cacheable `debug_traceTransaction` requests.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub(crate) struct TxTraceFlightKey {
    pub(crate) block_hash: B256,
    pub(crate) tx_hash: B256,
    pub(crate) variant: ResponseVariant,
}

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

/// Shared outcome broadcast to every waiter attached to an in-flight transaction trace.
pub(crate) type TxTraceOutcome = Result<RawJson, SharedTraceError>;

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
    result_rx: watch::Receiver<Option<TxTraceOutcome>>,
    #[cfg(test)]
    waiter_changed: tokio::sync::Notify,
}

/// RAII waiter handle: decrements the waiter count on drop and cancels the shared execution
/// only if this was the final active waiter before completion.
struct FlightWaiter {
    map: Arc<DashMap<TxTraceFlightKey, Arc<InFlightTrace>>>,
    key: TxTraceFlightKey,
    flight: Arc<InFlightTrace>,
}

impl Drop for FlightWaiter {
    fn drop(&mut self) {
        let cancel_to_fire = {
            let mut state = self.flight.state.lock().unwrap_or_else(|e| e.into_inner());
            state.waiters = state.waiters.saturating_sub(1);
            if state.waiters == 0 && !state.done { Some(state.cancel.clone()) } else { None }
        };
        #[cfg(test)]
        self.flight.waiter_changed.notify_waiters();
        // Never hold `flight.state` while cancelling or touching `DashMap` to preserve a single
        // lock order.
        if let Some(cancel) = cancel_to_fire {
            cancel.cancel();
            self.map.remove_if(&self.key, |_, existing| Arc::ptr_eq(existing, &self.flight));
        }
    }
}

/// Removes the flight from the map when the runner task exits (normal completion or unwind).
struct RunnerCleanup {
    map: Arc<DashMap<TxTraceFlightKey, Arc<InFlightTrace>>>,
    key: TxTraceFlightKey,
    flight: Arc<InFlightTrace>,
}

impl Drop for RunnerCleanup {
    fn drop(&mut self) {
        {
            let mut state = self.flight.state.lock().unwrap_or_else(|e| e.into_inner());
            state.done = true;
        }
        self.map.remove_if(&self.key, |_, existing| Arc::ptr_eq(existing, &self.flight));
    }
}

/// Result returned to a caller from [`TxTraceSingleFlight::execute`].
pub(crate) struct FlightReply {
    /// Computed trace JSON or shared error.
    pub(crate) outcome: TxTraceOutcome,
    /// Off-thread CPU nanoseconds reported by the blocking worker, claimed once by whichever
    /// live waiter wakes first (on both success and failure).
    pub(crate) cpu_ns: u64,
    /// `true` if this caller coalesced onto an existing in-flight execution.
    #[cfg(test)]
    pub(crate) coalesced: bool,
}

enum FlightSlot {
    Joined(Arc<InFlightTrace>),
    Started(Arc<InFlightTrace>, watch::Sender<Option<TxTraceOutcome>>, CancellationToken),
}

/// Process-wide single-flight map for `debug_traceTransaction`.
#[derive(Clone, Default)]
pub(crate) struct TxTraceSingleFlight {
    in_flight: Arc<DashMap<TxTraceFlightKey, Arc<InFlightTrace>>>,
}

impl TxTraceSingleFlight {
    /// Joins an active in-flight trace for `key` or spawns a new shared execution via `start`.
    ///
    /// `start` is invoked only for the initiator and receives a shared [`CancellationToken`].
    /// The returned future is spawned onto Tokio so disconnecting the initiator never drops
    /// the shared work while other waiters remain attached.
    pub(crate) async fn execute<F, Fut>(&self, key: TxTraceFlightKey, start: F) -> FlightReply
    where
        F: FnOnce(CancellationToken) -> Fut,
        Fut: Future<Output = (TxTraceOutcome, u64)> + Send + 'static,
    {
        let slot = match self.in_flight.entry(key) {
            Entry::Occupied(mut occupied) => {
                let existing = Arc::clone(occupied.get());
                let joined = {
                    let mut state = existing.state.lock().unwrap_or_else(|e| e.into_inner());
                    if state.waiters > 0 && !state.cancel.is_cancelled() {
                        state.waiters += 1;
                        true
                    } else {
                        false
                    }
                };
                if joined {
                    #[cfg(test)]
                    existing.waiter_changed.notify_waiters();
                    FlightSlot::Joined(existing)
                } else {
                    let (flight, tx, cancel) = new_flight();
                    occupied.insert(Arc::clone(&flight));
                    FlightSlot::Started(flight, tx, cancel)
                }
            }
            Entry::Vacant(vacant) => {
                let (flight, tx, cancel) = new_flight();
                vacant.insert(Arc::clone(&flight));
                FlightSlot::Started(flight, tx, cancel)
            }
        };

        let (flight, initiator_parts) = match slot {
            FlightSlot::Joined(existing) => {
                SingleFlightMetrics::new_for_type("coalesced").record();
                (existing, None)
            }
            FlightSlot::Started(flight, tx, cancel) => {
                SingleFlightMetrics::new_for_type("new").record();
                (Arc::clone(&flight), Some((flight, tx, cancel)))
            }
        };

        let mut rx = flight.result_rx.clone();
        let waiter =
            FlightWaiter { map: Arc::clone(&self.in_flight), key, flight: Arc::clone(&flight) };

        #[cfg(test)]
        let coalesced = initiator_parts.is_none();
        if let Some((runner_flight, tx, cancel)) = initiator_parts {
            let fut = start(cancel);
            let cleanup = RunnerCleanup {
                map: Arc::clone(&self.in_flight),
                key,
                flight: Arc::clone(&runner_flight),
            };
            tokio::spawn(async move {
                let _cleanup = cleanup;
                let (outcome, cpu_ns) = fut.await;
                runner_flight.cpu_unclaimed.store(cpu_ns, Ordering::Release);
                let _ = tx.send(Some(outcome));
            });
        }

        let outcome = match rx.wait_for(|v| v.is_some()).await {
            Ok(guard) => guard.as_ref().expect("wait_for guarantees Some").clone(),
            Err(_) => Err(SharedTraceError::Internal(
                "trace execution task terminated unexpectedly".to_string(),
            )),
        };
        let cpu_ns = waiter.flight.cpu_unclaimed.swap(0, Ordering::AcqRel);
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

    /// Waits deterministically until the in-flight entry for `key` reaches `expected` waiters.
    #[cfg(test)]
    async fn wait_for_waiters(&self, key: &TxTraceFlightKey, expected: usize) {
        loop {
            let flight = self.in_flight.get(key).map(|entry| Arc::clone(entry.value()));
            let Some(flight) = flight else {
                if expected == 0 {
                    return;
                }
                tokio::task::yield_now().await;
                continue;
            };
            let notified = flight.waiter_changed.notified();
            tokio::pin!(notified);
            notified.as_mut().enable();
            let count = flight.state.lock().unwrap_or_else(|e| e.into_inner()).waiters;
            if count == expected {
                return;
            }
            notified.await;
        }
    }
}

type NewFlightParts =
    (Arc<InFlightTrace>, watch::Sender<Option<TxTraceOutcome>>, CancellationToken);

fn new_flight() -> NewFlightParts {
    let cancel = CancellationToken::new();
    let (tx, rx) = watch::channel(None);
    let flight = Arc::new(InFlightTrace {
        state: Mutex::new(FlightState { waiters: 1, done: false, cancel: cancel.clone() }),
        cpu_unclaimed: AtomicU64::new(0),
        result_rx: rx,
        #[cfg(test)]
        waiter_changed: tokio::sync::Notify::new(),
    });
    (flight, tx, cancel)
}

#[cfg(test)]
mod tests {
    use std::{
        sync::atomic::{AtomicBool, AtomicUsize},
        time::Duration,
    };

    use tokio::sync::Notify;

    use super::*;

    fn test_key(byte: u8) -> TxTraceFlightKey {
        TxTraceFlightKey {
            block_hash: B256::from([byte; 32]),
            tx_hash: B256::from([byte.wrapping_add(1); 32]),
            variant: ResponseVariant::Default,
        }
    }

    /// Concurrent callers share one execution, receive the same response bytes, and claim the
    /// worker's CPU time exactly once across the coalesced group.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn concurrent_callers_coalesce_onto_one_execution() {
        let sf = TxTraceSingleFlight::default();
        let key = test_key(1);
        let starts = Arc::new(AtomicUsize::new(0));
        let gate = Arc::new(Notify::new());
        let entered = Arc::new(Notify::new());

        let sf1 = sf.clone();
        let starts1 = Arc::clone(&starts);
        let gate1 = Arc::clone(&gate);
        let entered1 = Arc::clone(&entered);
        let t1 = tokio::spawn(async move {
            sf1.execute(key, move |_cancel| async move {
                starts1.fetch_add(1, Ordering::Relaxed);
                entered1.notify_one();
                gate1.notified().await;
                let json = RawJson::try_new(&serde_json::json!({"ok": true})).unwrap();
                (Ok(json), 42)
            })
            .await
        });

        entered.notified().await;

        let sf2 = sf.clone();
        let starts2 = Arc::clone(&starts);
        let t2 = tokio::spawn(async move {
            sf2.execute(key, move |_cancel| async move {
                starts2.fetch_add(1, Ordering::Relaxed);
                unreachable!("second caller must coalesce")
            })
            .await
        });

        sf.wait_for_waiters(&key, 2).await;
        gate.notify_one();

        let (r1, r2) = tokio::join!(t1, t2);
        let r1 = r1.unwrap();
        let r2 = r2.unwrap();
        assert_eq!(starts.load(Ordering::Relaxed), 1);
        assert!(!r1.coalesced);
        assert!(r2.coalesced);
        assert_eq!(r1.cpu_ns + r2.cpu_ns, 42, "worker CPU must be attributed once, not doubled");
        assert!(r1.cpu_ns == 0 || r2.cpu_ns == 0);
        let j1 = r1.outcome.unwrap();
        let j2 = r2.outcome.unwrap();
        assert!(j1.shares_bytes_with(&j2));
        assert_eq!(sf.active_flights(), 0);
    }

    /// Dropping the initiator while another waiter is active must NOT cancel the shared
    /// execution; the remaining waiter receives both the completed trace and its CPU time.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn dropping_initiator_does_not_cancel_while_second_waiter_is_active() {
        let sf = TxTraceSingleFlight::default();
        let key = test_key(2);
        let cancel_observed = Arc::new(AtomicBool::new(false));
        let entered = Arc::new(Notify::new());
        let gate = Arc::new(Notify::new());

        let sf1 = sf.clone();
        let cancel_obs = Arc::clone(&cancel_observed);
        let entered1 = Arc::clone(&entered);
        let gate1 = Arc::clone(&gate);
        let t1 = tokio::spawn(async move {
            sf1.execute(key, move |cancel| async move {
                entered1.notify_one();
                gate1.notified().await;
                cancel_obs.store(cancel.is_cancelled(), Ordering::Relaxed);
                let json = RawJson::try_new(&serde_json::json!({"shared": 1})).unwrap();
                (Ok(json), 77)
            })
            .await
        });

        entered.notified().await;

        let sf2 = sf.clone();
        let t2 = tokio::spawn(async move {
            sf2.execute(key, move |_c| async move { unreachable!("must coalesce") }).await
        });

        sf.wait_for_waiters(&key, 2).await;
        // Disconnect the initiator while t2 is still waiting.
        t1.abort();
        let _ = t1.await;
        sf.wait_for_waiters(&key, 1).await;

        // Release the runner; t2 must succeed, claim CPU, and cancel must never have tripped.
        gate.notify_one();
        let r2 = t2.await.unwrap();
        assert!(!cancel_observed.load(Ordering::Relaxed), "shared flight must not cancel early");
        assert_eq!(r2.cpu_ns, 77, "surviving waiter must inherit CPU attribution");
        assert_eq!(r2.outcome.unwrap().as_str(), r#"{"shared":1}"#);
        assert_eq!(sf.active_flights(), 0);
    }

    /// Worker CPU spent on a failing single-flight trace is still returned to the caller so
    /// error paths do not lose off-thread CPU attribution.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn error_outcome_still_returns_worker_cpu() {
        let sf = TxTraceSingleFlight::default();
        let key = test_key(4);

        let reply = sf
            .execute(key, move |_cancel| async move {
                (Err(SharedTraceError::Aborted(TraceAbort::CallFrameLimit { limit: 10 })), 123_456)
            })
            .await;

        assert!(matches!(
            reply.outcome,
            Err(SharedTraceError::Aborted(TraceAbort::CallFrameLimit { limit: 10 }))
        ));
        assert_eq!(reply.cpu_ns, 123_456);
        assert_eq!(sf.active_flights(), 0);
    }

    /// Dropping the last remaining waiter trips cancellation promptly and clears the flight
    /// map so a subsequent request starts fresh.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn dropping_last_waiter_cancels_shared_execution() {
        let sf = TxTraceSingleFlight::default();
        let key = test_key(3);
        let entered = Arc::new(Notify::new());
        let cancelled = Arc::new(Notify::new());

        let sf1 = sf.clone();
        let entered1 = Arc::clone(&entered);
        let cancelled1 = Arc::clone(&cancelled);
        let t1 = tokio::spawn(async move {
            sf1.execute(key, move |cancel| async move {
                entered1.notify_one();
                cancel.cancelled().await;
                assert!(cancel.is_cancelled());
                cancelled1.notify_one();
                (Err(SharedTraceError::Aborted(TraceAbort::Cancelled)), 0)
            })
            .await
        });

        entered.notified().await;

        let sf2 = sf.clone();
        let t2 = tokio::spawn(async move {
            sf2.execute(key, move |_c| async move { unreachable!("must coalesce") }).await
        });

        sf.wait_for_waiters(&key, 2).await;
        t1.abort();
        let _ = t1.await;
        sf.wait_for_waiters(&key, 1).await;
        // Still one waiter (t2) active: runner must not have been cancelled yet.
        assert!(
            tokio::time::timeout(Duration::from_millis(30), cancelled.notified()).await.is_err(),
            "must not cancel while second waiter is alive"
        );

        // Drop the final waiter: cancellation must fire immediately.
        t2.abort();
        let _ = t2.await;
        tokio::time::timeout(Duration::from_secs(2), cancelled.notified())
            .await
            .expect("dropping the final waiter must trip cancellation");
        assert_eq!(sf.active_flights(), 0);
    }
}
