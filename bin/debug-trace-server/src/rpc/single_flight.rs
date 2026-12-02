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
        atomic::{AtomicBool, Ordering},
    },
};

use alloy_primitives::B256;
use dashmap::{DashMap, mapref::entry::Entry};
use tokio::sync::{Notify, watch};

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
}

impl From<TraceError> for SharedTraceError {
    fn from(err: TraceError) -> Self {
        match err {
            TraceError::Data(e) => Self::Data(e.to_string()),
            TraceError::Request(msg) => Self::Request(msg),
            TraceError::Aborted(abort) => Self::Aborted(abort),
        }
    }
}

/// Shared outcome broadcast to every waiter attached to an in-flight transaction trace.
pub(crate) type TxTraceOutcome = Result<RawJson, SharedTraceError>;

/// Mutable lifecycle state for one in-flight trace execution.
struct FlightState {
    waiters: usize,
    done: bool,
    cancel: Arc<AtomicBool>,
}

struct InFlightTrace {
    state: Mutex<FlightState>,
    cancel_notify: Arc<Notify>,
    result_rx: watch::Receiver<Option<(TxTraceOutcome, u64)>>,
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
        let should_cancel = {
            let mut state = self.flight.state.lock().unwrap_or_else(|e| e.into_inner());
            state.waiters = state.waiters.saturating_sub(1);
            if state.waiters == 0 && !state.done {
                state.cancel.store(true, Ordering::Relaxed);
                true
            } else {
                false
            }
        };
        // Never hold `flight.state` while touching `DashMap` to preserve a single lock order.
        if should_cancel {
            self.flight.cancel_notify.notify_waiters();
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
    /// Off-thread CPU nanoseconds reported by the blocking worker (attributed to the initiator).
    pub(crate) cpu_ns: u64,
    /// `true` if this caller coalesced onto an existing in-flight execution.
    #[cfg(test)]
    pub(crate) coalesced: bool,
}

/// Process-wide single-flight map for `debug_traceTransaction`.
#[derive(Clone, Default)]
pub(crate) struct TxTraceSingleFlight {
    in_flight: Arc<DashMap<TxTraceFlightKey, Arc<InFlightTrace>>>,
}

impl TxTraceSingleFlight {
    /// Joins an active in-flight trace for `key` or spawns a new shared execution via `start`.
    ///
    /// `start` is invoked only for the initiator and receives `(cancel_flag, cancel_notify)`.
    /// The returned future is spawned onto Tokio so disconnecting the initiator never drops
    /// the shared work while other waiters remain attached.
    pub(crate) async fn execute<F, Fut>(&self, key: TxTraceFlightKey, start: F) -> FlightReply
    where
        F: FnOnce(Arc<AtomicBool>, Arc<Notify>) -> Fut,
        Fut: Future<Output = (TxTraceOutcome, u64)> + Send + 'static,
    {
        let (waiter, mut rx, initiator_parts) = match self.in_flight.entry(key) {
            Entry::Occupied(mut occupied) => {
                let existing = Arc::clone(occupied.get());
                let joined = {
                    let mut state = existing.state.lock().unwrap_or_else(|e| e.into_inner());
                    if state.waiters > 0 && !state.cancel.load(Ordering::Relaxed) {
                        state.waiters += 1;
                        true
                    } else {
                        false
                    }
                };
                if joined {
                    let rx = existing.result_rx.clone();
                    drop(occupied);
                    SingleFlightMetrics::new_for_type("coalesced").record();
                    let waiter =
                        FlightWaiter { map: Arc::clone(&self.in_flight), key, flight: existing };
                    (waiter, rx, None)
                } else {
                    let (flight, tx, cancel, notify) = new_flight();
                    let rx = flight.result_rx.clone();
                    occupied.insert(Arc::clone(&flight));
                    drop(occupied);
                    SingleFlightMetrics::new_for_type("new").record();
                    let waiter = FlightWaiter {
                        map: Arc::clone(&self.in_flight),
                        key,
                        flight: Arc::clone(&flight),
                    };
                    (waiter, rx, Some((flight, tx, cancel, notify)))
                }
            }
            Entry::Vacant(vacant) => {
                let (flight, tx, cancel, notify) = new_flight();
                let rx = flight.result_rx.clone();
                drop(vacant.insert(Arc::clone(&flight)));
                SingleFlightMetrics::new_for_type("new").record();
                let waiter = FlightWaiter {
                    map: Arc::clone(&self.in_flight),
                    key,
                    flight: Arc::clone(&flight),
                };
                (waiter, rx, Some((flight, tx, cancel, notify)))
            }
        };

        let coalesced = initiator_parts.is_none();
        if let Some((flight, tx, cancel, notify)) = initiator_parts {
            let fut = start(cancel, notify);
            let cleanup = RunnerCleanup { map: Arc::clone(&self.in_flight), key, flight };
            tokio::spawn(async move {
                let _cleanup = cleanup;
                let res = fut.await;
                let _ = tx.send(Some(res));
            });
        }

        let (outcome, cpu_ns) = match rx.wait_for(|v| v.is_some()).await {
            Ok(guard) => guard.as_ref().expect("wait_for guarantees Some").clone(),
            Err(_) => (
                Err(SharedTraceError::Request(
                    "trace execution task terminated unexpectedly".to_string(),
                )),
                0,
            ),
        };
        drop(waiter);

        FlightReply {
            outcome,
            cpu_ns: if coalesced { 0 } else { cpu_ns },
            #[cfg(test)]
            coalesced,
        }
    }

    #[cfg(test)]
    fn active_flights(&self) -> usize {
        self.in_flight.len()
    }
}

type NewFlightParts = (
    Arc<InFlightTrace>,
    watch::Sender<Option<(TxTraceOutcome, u64)>>,
    Arc<AtomicBool>,
    Arc<Notify>,
);

fn new_flight() -> NewFlightParts {
    let cancel = Arc::new(AtomicBool::new(false));
    let cancel_notify = Arc::new(Notify::new());
    let (tx, rx) = watch::channel(None);
    let flight = Arc::new(InFlightTrace {
        state: Mutex::new(FlightState { waiters: 1, done: false, cancel: Arc::clone(&cancel) }),
        cancel_notify: Arc::clone(&cancel_notify),
        result_rx: rx,
    });
    (flight, tx, cancel, cancel_notify)
}

#[cfg(test)]
mod tests {
    use std::{sync::atomic::AtomicUsize, time::Duration};

    use super::*;

    fn test_key(byte: u8) -> TxTraceFlightKey {
        TxTraceFlightKey {
            block_hash: B256::from([byte; 32]),
            tx_hash: B256::from([byte.wrapping_add(1); 32]),
            variant: ResponseVariant::Default,
        }
    }

    /// Concurrent callers share one execution and both receive the same response bytes.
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
            sf1.execute(key, move |_cancel, _notify| async move {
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
            sf2.execute(key, move |_cancel, _notify| async move {
                starts2.fetch_add(1, Ordering::Relaxed);
                unreachable!("second caller must coalesce")
            })
            .await
        });

        tokio::time::sleep(Duration::from_millis(20)).await;
        gate.notify_one();

        let (r1, r2) = tokio::join!(t1, t2);
        let r1 = r1.unwrap();
        let r2 = r2.unwrap();
        assert_eq!(starts.load(Ordering::Relaxed), 1);
        assert!(!r1.coalesced);
        assert!(r2.coalesced);
        assert_eq!(r1.cpu_ns, 42);
        assert_eq!(r2.cpu_ns, 0);
        let j1 = r1.outcome.unwrap();
        let j2 = r2.outcome.unwrap();
        assert!(j1.shares_bytes_with(&j2));
        assert_eq!(sf.active_flights(), 0);
    }

    /// Dropping the initiator while another waiter is active must NOT cancel the shared
    /// execution; the remaining waiter still receives the completed trace.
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
            sf1.execute(key, move |cancel, _notify| async move {
                entered1.notify_one();
                gate1.notified().await;
                cancel_obs.store(cancel.load(Ordering::Relaxed), Ordering::Relaxed);
                let json = RawJson::try_new(&serde_json::json!({"shared": 1})).unwrap();
                (Ok(json), 10)
            })
            .await
        });

        entered.notified().await;

        let sf2 = sf.clone();
        let t2 = tokio::spawn(async move {
            sf2.execute(key, move |_c, _n| async move { unreachable!("must coalesce") }).await
        });

        tokio::time::sleep(Duration::from_millis(20)).await;
        // Disconnect the initiator while t2 is still waiting.
        t1.abort();
        let _ = t1.await;
        tokio::time::sleep(Duration::from_millis(20)).await;

        // Release the runner; t2 must succeed and cancel must never have tripped.
        gate.notify_one();
        let r2 = t2.await.unwrap();
        assert!(!cancel_observed.load(Ordering::Relaxed), "shared flight must not cancel early");
        assert_eq!(r2.outcome.unwrap().as_str(), r#"{"shared":1}"#);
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
            sf1.execute(key, move |cancel, notify| async move {
                entered1.notify_one();
                notify.notified().await;
                assert!(cancel.load(Ordering::Relaxed));
                cancelled1.notify_one();
                (Err(SharedTraceError::Aborted(TraceAbort::Cancelled)), 0)
            })
            .await
        });

        entered.notified().await;

        let sf2 = sf.clone();
        let t2 = tokio::spawn(async move {
            sf2.execute(key, move |_c, _n| async move { unreachable!("must coalesce") }).await
        });

        tokio::time::sleep(Duration::from_millis(20)).await;
        t1.abort();
        let _ = t1.await;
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
