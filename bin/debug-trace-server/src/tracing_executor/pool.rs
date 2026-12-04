//! Dedicated blocking thread pool for CPU-bound EVM trace execution.
//!
//! Offloads synchronous trace replay and serialization off Tokio's async worker threads so
//! cached responses, `/metrics`, RPC accept loops, and chain sync remain responsive while
//! trace slots are busy.
//!
//! Concurrency is bounded by an [`Arc<Semaphore>`] matching the worker pool size. Each
//! acquired [`OwnedSemaphorePermit`] is moved into the blocking task itself rather than held
//! on the request future, so dropping the caller's future cannot release the slot until the
//! blocking task has actually observed cancellation and exited.

use std::{
    sync::Arc,
    time::{Duration, Instant},
};

use eyre::Result;
use tokio::sync::{OwnedSemaphorePermit, Semaphore, oneshot};
use tokio_util::sync::CancellationToken;

use super::{
    TraceError,
    guard::{TraceAbort, TraceExecutionContext, TraceLimits, safe_deadline},
};

/// Stack size for each blocking trace worker thread (8 MiB).
const TRACE_WORKER_STACK_SIZE: usize = 8 * 1024 * 1024;

/// Upper bound accepted by `--trace-max-concurrent` so a misconfigured CLI value cannot request an
/// unbounded OS thread pool.
pub const MAX_TRACE_CONCURRENT: u64 = 4_096;

/// Clamps a raw trace worker count to `[1, MAX_TRACE_CONCURRENT]`.
pub fn clamp_trace_max_concurrent(raw: usize) -> usize {
    let max = usize::try_from(MAX_TRACE_CONCURRENT).unwrap_or(usize::MAX);
    raw.clamp(1, max)
}

/// Default concurrent trace workers when `--trace-max-concurrent` is unset: one per host CPU,
/// capped at [`MAX_TRACE_CONCURRENT`].
pub fn default_trace_max_concurrent() -> usize {
    clamp_trace_max_concurrent(std::thread::available_parallelism().map(usize::from).unwrap_or(4))
}

/// Extracts a readable message from a caught panic payload.
fn panic_message(payload: &(dyn std::any::Any + Send)) -> String {
    if let Some(s) = payload.downcast_ref::<&str>() {
        (*s).to_string()
    } else if let Some(s) = payload.downcast_ref::<String>() {
        s.clone()
    } else {
        "non-string panic payload".to_string()
    }
}

/// Bounded blocking worker pool executing EVM traces off the Tokio runtime.
#[derive(Clone)]
pub struct TracePool {
    pool: Arc<rayon::ThreadPool>,
    semaphore: Arc<Semaphore>,
    limits: TraceLimits,
    max_concurrent: usize,
}

impl TracePool {
    /// Builds a dedicated blocking pool of `max_concurrent` worker threads (minimum 1) enforcing
    /// `limits` on every dispatched trace.
    pub fn new(max_concurrent: usize, limits: TraceLimits) -> Result<Self> {
        let max_concurrent = max_concurrent.max(1);
        let pool = rayon::ThreadPoolBuilder::new()
            .num_threads(max_concurrent)
            .stack_size(TRACE_WORKER_STACK_SIZE)
            .thread_name(|idx| format!("trace-worker-{idx}"))
            .build()
            .map_err(|e| eyre::eyre!("failed to build trace worker pool: {e}"))?;
        Ok(Self {
            pool: Arc::new(pool),
            semaphore: Arc::new(Semaphore::new(max_concurrent)),
            limits,
            max_concurrent,
        })
    }

    /// Maximum concurrent blocking trace executions allowed by this pool.
    pub fn max_concurrent(&self) -> usize {
        self.max_concurrent
    }

    /// Computes the effective per-request trace timeout, always capped by the server's
    /// configured maximum timeout so callers cannot extend past it.
    pub fn effective_timeout(&self, requested: Option<Duration>) -> Duration {
        requested.map_or(self.limits.timeout, |d| d.min(self.limits.timeout))
    }

    /// Number of currently idle trace worker permits.
    #[cfg(test)]
    pub fn available_permits(&self) -> usize {
        self.semaphore.available_permits()
    }

    /// Resolves once every worker permit is back, i.e. every dispatched closure has exited.
    #[cfg(test)]
    pub async fn wait_idle(&self) {
        let all = u32::try_from(self.max_concurrent).expect("test pool size fits u32");
        drop(self.semaphore.acquire_many(all).await.expect("trace pool semaphore open"));
    }

    /// Runs a trace closure on the blocking pool for a single caller.
    ///
    /// Dropping the returned future cancels the trace's token immediately, while
    /// `hold_until_exit` (such as an admission execution permit) and the pool's CPU permit
    /// remain owned by the blocking task until it actually returns. The trace deadline is
    /// anchored at `request_start` so time spent waiting on fetches or the trace pool queue
    /// counts against the effective timeout rather than extending it.
    pub async fn run<T, H, F>(
        &self,
        hold_until_exit: H,
        request_start: Instant,
        requested_timeout: Option<Duration>,
        f: F,
    ) -> Result<T, TraceError>
    where
        T: Send + 'static,
        H: Send + 'static,
        F: FnOnce(TraceExecutionContext) -> Result<T, TraceError> + Send + 'static,
    {
        let cancel = CancellationToken::new();
        let cancel_on_drop = cancel.clone().drop_guard();
        let (result, cpu_ns) = self
            .run_cancellable(cancel, hold_until_exit, request_start, requested_timeout, f)
            .await;
        cancel_on_drop.disarm();
        crate::middleware::timing::record_off_thread_cpu(cpu_ns);
        result
    }

    /// Runs a trace closure controlled by an externally managed [`CancellationToken`], returning
    /// both the trace result and the worker thread CPU nanoseconds (on success and failure alike).
    ///
    /// Used directly by shared single-flight execution so cancellation fires only when the
    /// final waiter drops rather than on any single caller's disconnect.
    pub async fn run_cancellable<T, H, F>(
        &self,
        cancel: CancellationToken,
        hold_until_exit: H,
        request_start: Instant,
        requested_timeout: Option<Duration>,
        f: F,
    ) -> (Result<T, TraceError>, u64)
    where
        T: Send + 'static,
        H: Send + 'static,
        F: FnOnce(TraceExecutionContext) -> Result<T, TraceError> + Send + 'static,
    {
        if cancel.is_cancelled() {
            return (Err(TraceError::Aborted(TraceAbort::Cancelled)), 0);
        }

        let timeout = self.effective_timeout(requested_timeout);
        let deadline = safe_deadline(request_start, timeout);
        if Instant::now() >= deadline {
            return (Err(TraceError::Aborted(TraceAbort::Timeout { timeout })), 0);
        }

        let permit = match self.acquire_permit(deadline, timeout, &cancel).await {
            Ok(permit) if !cancel.is_cancelled() => permit,
            Ok(_) => return (Err(TraceError::Aborted(TraceAbort::Cancelled)), 0),
            Err(err) => return (Err(err), 0),
        };

        let limits = TraceLimits { timeout, ..self.limits };
        let exec_ctx = TraceExecutionContext { limits, deadline, cancel: cancel.clone() };
        let span = tracing::Span::current();
        let (tx, rx) = oneshot::channel();
        self.pool.spawn(move || {
            let _entered = span.enter();
            // Both permits stay owned by this blocking closure until execution exits.
            let _cpu_permit = permit;
            let _held = hold_until_exit;
            let cpu_start = crate::middleware::timing::thread_cpu_time();
            let outcome =
                std::panic::catch_unwind(std::panic::AssertUnwindSafe(move || f(exec_ctx)));
            let cpu_ns = crate::middleware::timing::thread_cpu_time()
                .saturating_sub(cpu_start)
                .as_nanos() as u64;
            let result = match outcome {
                Ok(res) => res,
                Err(payload) => {
                    let msg = panic_message(payload.as_ref());
                    tracing::error!(panic = %msg, "Trace worker panicked");
                    Err(TraceError::Panic(msg))
                }
            };
            let _ = tx.send((result, cpu_ns));
        });

        let (result, cpu_ns) = rx.await.unwrap_or_else(|_| {
            (Err(TraceError::Panic("trace worker terminated unexpectedly".to_string())), 0)
        });
        // Re-check cancellation and deadline on the async side after receiving `Ok` so
        // scheduling delay between worker completion and resumption never returns a timed-out
        // result or writes it into the response cache.
        if result.is_ok() {
            if cancel.is_cancelled() {
                return (Err(TraceError::Aborted(TraceAbort::Cancelled)), cpu_ns);
            }
            if Instant::now() >= deadline {
                return (Err(TraceError::Aborted(TraceAbort::Timeout { timeout })), cpu_ns);
            }
        }
        (result, cpu_ns)
    }

    async fn acquire_permit(
        &self,
        deadline: Instant,
        timeout: Duration,
        cancel: &CancellationToken,
    ) -> Result<OwnedSemaphorePermit, TraceError> {
        let acquire =
            tokio::time::timeout_at(deadline.into(), Arc::clone(&self.semaphore).acquire_owned());
        tokio::select! {
            biased;
            () = cancel.cancelled() => Err(TraceError::Aborted(TraceAbort::Cancelled)),
            res = acquire => res
                .map_err(|_| TraceError::Aborted(TraceAbort::Timeout { timeout }))?
                .map_err(|_| TraceError::Panic("trace worker pool closed".to_string())),
        }
    }
}
