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

use std::{sync::Arc, time::Instant};

use eyre::Result;
use tokio::sync::{Semaphore, oneshot};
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

/// Default concurrent trace workers when `--trace-max-concurrent` is unset: one per host CPU.
pub fn default_trace_max_concurrent() -> usize {
    std::thread::available_parallelism().map(usize::from).unwrap_or(4)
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

/// Cancels a [`CancellationToken`] if the owning future is dropped before completion.
struct CancelOnDrop {
    cancel: CancellationToken,
    armed: bool,
}

impl CancelOnDrop {
    fn new(cancel: CancellationToken) -> Self {
        Self { cancel, armed: true }
    }

    fn disarm(&mut self) {
        self.armed = false;
    }
}

impl Drop for CancelOnDrop {
    fn drop(&mut self) {
        if self.armed {
            self.cancel.cancel();
        }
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
    pub fn effective_timeout(&self, requested: Option<std::time::Duration>) -> std::time::Duration {
        requested.map_or(self.limits.timeout, |d| d.min(self.limits.timeout))
    }

    /// Number of currently idle trace worker permits.
    #[cfg(test)]
    pub fn available_permits(&self) -> usize {
        self.semaphore.available_permits()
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
        requested_timeout: Option<std::time::Duration>,
        f: F,
    ) -> Result<T, TraceError>
    where
        T: Send + 'static,
        H: Send + 'static,
        F: FnOnce(TraceExecutionContext) -> Result<T, TraceError> + Send + 'static,
    {
        let cancel = CancellationToken::new();
        let mut cancel_guard = CancelOnDrop::new(cancel.clone());
        let (result, cpu_ns) = self
            .run_cancellable(cancel, hold_until_exit, request_start, requested_timeout, f)
            .await;
        cancel_guard.disarm();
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
        requested_timeout: Option<std::time::Duration>,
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

        let effective_timeout = self.effective_timeout(requested_timeout);
        let effective_limits = TraceLimits { timeout: effective_timeout, ..self.limits };
        let deadline = safe_deadline(request_start, effective_timeout);
        if Instant::now() >= deadline {
            return (
                Err(TraceError::Aborted(TraceAbort::Timeout { timeout: effective_timeout })),
                0,
            );
        }

        let permit = match self.acquire_permit(deadline, effective_timeout, &cancel).await {
            Ok(permit) => permit,
            Err(err) => return (Err(err), 0),
        };

        if cancel.is_cancelled() {
            drop(permit);
            return (Err(TraceError::Aborted(TraceAbort::Cancelled)), 0);
        }

        let exec_ctx = TraceExecutionContext::with_deadline(effective_limits, deadline, cancel);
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

        match rx.await {
            Ok((result, cpu_ns)) => (result, cpu_ns),
            Err(_) => {
                (Err(TraceError::Panic("trace worker terminated unexpectedly".to_string())), 0)
            }
        }
    }

    async fn acquire_permit(
        &self,
        deadline: Instant,
        timeout: std::time::Duration,
        cancel: &CancellationToken,
    ) -> Result<tokio::sync::OwnedSemaphorePermit, TraceError> {
        let sem = Arc::clone(&self.semaphore);
        let acquire = tokio::time::timeout_at(deadline.into(), sem.acquire_owned());
        tokio::select! {
            biased;
            () = cancel.cancelled() => Err(TraceError::Aborted(TraceAbort::Cancelled)),
            res = acquire => res
                .map_err(|_| TraceError::Aborted(TraceAbort::Timeout { timeout }))?
                .map_err(|_| TraceError::Panic("trace worker pool closed".to_string())),
        }
    }
}
