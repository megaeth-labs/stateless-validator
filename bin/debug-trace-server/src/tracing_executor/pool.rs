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
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
    time::Instant,
};

use eyre::Result;
use tokio::sync::{Notify, Semaphore, oneshot};

use super::{
    TraceError,
    guard::{TraceAbort, TraceExecutionContext, TraceLimits},
};

/// Stack size for each blocking trace worker thread (8 MiB).
const TRACE_WORKER_STACK_SIZE: usize = 8 * 1024 * 1024;

/// Default concurrent trace workers when `--trace-max-concurrent` is unset: one per host CPU.
pub fn default_trace_max_concurrent() -> usize {
    std::thread::available_parallelism().map(usize::from).unwrap_or(4)
}

/// Drops a cancellation flag to `true` if the owning future is cancelled before completion.
struct CancelOnDrop {
    cancel: Arc<AtomicBool>,
    armed: bool,
}

impl CancelOnDrop {
    fn new(cancel: Arc<AtomicBool>) -> Self {
        Self { cancel, armed: true }
    }

    fn disarm(&mut self) {
        self.armed = false;
    }
}

impl Drop for CancelOnDrop {
    fn drop(&mut self) {
        if self.armed {
            self.cancel.store(true, Ordering::Relaxed);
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
    /// Dropping the returned future trips the trace's cancellation flag immediately, while
    /// `hold_until_exit` (such as an admission execution permit) and the pool's CPU permit
    /// remain owned by the blocking task until it actually returns. An optional
    /// `requested_timeout` can narrow the deadline but never exceed the pool's configured
    /// timeout.
    pub async fn run<T, H, F>(
        &self,
        hold_until_exit: H,
        requested_timeout: Option<std::time::Duration>,
        f: F,
    ) -> Result<T, TraceError>
    where
        T: Send + 'static,
        H: Send + 'static,
        F: FnOnce(TraceExecutionContext) -> Result<T, TraceError> + Send + 'static,
    {
        let cancel = Arc::new(AtomicBool::new(false));
        let mut cancel_guard = CancelOnDrop::new(Arc::clone(&cancel));
        let (result, cpu_ns) =
            self.run_cancellable(cancel, None, hold_until_exit, requested_timeout, f).await?;
        cancel_guard.disarm();
        crate::middleware::timing::record_off_thread_cpu(cpu_ns);
        Ok(result)
    }

    /// Runs a trace closure controlled by an externally managed `cancel` flag (and optional
    /// wake `cancel_notify`), returning both the result and the worker thread CPU nanoseconds.
    ///
    /// Used directly by shared single-flight execution so cancellation fires only when the
    /// final waiter drops rather than on any single caller's disconnect.
    pub async fn run_cancellable<T, H, F>(
        &self,
        cancel: Arc<AtomicBool>,
        cancel_notify: Option<Arc<Notify>>,
        hold_until_exit: H,
        requested_timeout: Option<std::time::Duration>,
        f: F,
    ) -> Result<(T, u64), TraceError>
    where
        T: Send + 'static,
        H: Send + 'static,
        F: FnOnce(TraceExecutionContext) -> Result<T, TraceError> + Send + 'static,
    {
        if cancel.load(Ordering::Relaxed) {
            return Err(TraceError::Aborted(TraceAbort::Cancelled));
        }

        let effective_timeout = self.effective_timeout(requested_timeout);
        let effective_limits = TraceLimits { timeout: effective_timeout, ..self.limits };
        let deadline = Instant::now().checked_add(effective_timeout).unwrap_or_else(Instant::now);
        let permit = self
            .acquire_permit(deadline, effective_timeout, &cancel, cancel_notify.as_deref())
            .await?;

        if cancel.load(Ordering::Relaxed) {
            drop(permit);
            return Err(TraceError::Aborted(TraceAbort::Cancelled));
        }

        let exec_ctx = TraceExecutionContext::with_deadline(effective_limits, deadline, cancel);
        let (tx, rx) = oneshot::channel();
        self.pool.spawn(move || {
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
                Err(_) => Err(TraceError::Request("trace worker panicked".to_string())),
            };
            let _ = tx.send((result, cpu_ns));
        });

        match rx.await {
            Ok((Ok(value), cpu_ns)) => Ok((value, cpu_ns)),
            Ok((Err(err), cpu_ns)) => {
                crate::middleware::timing::record_off_thread_cpu(cpu_ns);
                Err(err)
            }
            Err(_) => Err(TraceError::Request("trace worker terminated unexpectedly".to_string())),
        }
    }

    async fn acquire_permit(
        &self,
        deadline: Instant,
        timeout: std::time::Duration,
        cancel: &AtomicBool,
        cancel_notify: Option<&Notify>,
    ) -> Result<tokio::sync::OwnedSemaphorePermit, TraceError> {
        let sem = Arc::clone(&self.semaphore);

        let acquire = tokio::time::timeout_at(deadline.into(), sem.acquire_owned());
        let acquired = if let Some(notify) = cancel_notify {
            // Register the notification future before re-checking `cancel` so a signal arriving
            // concurrently cannot be missed.
            let notified = notify.notified();
            tokio::pin!(notified);
            notified.as_mut().enable();
            if cancel.load(Ordering::Relaxed) {
                return Err(TraceError::Aborted(TraceAbort::Cancelled));
            }
            tokio::select! {
                biased;
                () = &mut notified => {
                    return Err(TraceError::Aborted(TraceAbort::Cancelled));
                }
                res = acquire => res,
            }
        } else {
            acquire.await
        };

        acquired
            .map_err(|_| TraceError::Aborted(TraceAbort::Timeout { timeout }))?
            .map_err(|_| TraceError::Request("trace worker pool closed".to_string()))
    }
}
