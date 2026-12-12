//! Two-phase inbound admission control: non-blocking gate CAS in [`AdmissionLayer`] +
//! resizable FIFO semaphore execution permit wait in [`AdmissionLimiter::acquire_execution`].
use std::{
    future::Future,
    sync::{
        Arc, Mutex,
        atomic::{AtomicU64, AtomicUsize, Ordering},
    },
    time::Instant,
};

use futures::future::Either;
use jsonrpsee::server::middleware::rpc::{
    Batch, MethodResponse, Notification, Request, RpcServiceT,
};
use tokio::sync::{OwnedSemaphorePermit, Semaphore};
use tower::Layer;

use crate::{metrics, response_cache::TraceWeight};
pub(crate) const QUEUE_FULL_CODE: i32 = -32013;
pub(crate) const QUEUE_FULL_MESSAGE: &str = "Request queue is full";
pub(crate) fn queue_full_error() -> jsonrpsee::types::ErrorObjectOwned {
    jsonrpsee::types::ErrorObject::borrowed(QUEUE_FULL_CODE, QUEUE_FULL_MESSAGE, None)
}
struct ResizableSemaphore {
    sem: Arc<Semaphore>,
    limit: AtomicU64,
    debt: AtomicU64,
    checked_out: AtomicUsize,
    resize: Mutex<()>,
    #[cfg(test)]
    shrink_window_hook: Mutex<Option<Box<dyn FnOnce() + Send>>>,
}
impl std::fmt::Debug for ResizableSemaphore {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ResizableSemaphore")
            .field("limit", &self.limit)
            .field("debt", &self.debt)
            .field("checked_out", &self.checked_out)
            .finish()
    }
}
impl ResizableSemaphore {
    fn new(permits: u64) -> Self {
        let p = clamp_permits(permits);
        Self {
            sem: Arc::new(Semaphore::new(p as usize)),
            limit: AtomicU64::new(p),
            debt: AtomicU64::new(0),
            checked_out: AtomicUsize::new(0),
            resize: Mutex::new(()),
            #[cfg(test)]
            shrink_window_hook: Mutex::new(None),
        }
    }
    fn limit(&self) -> u64 {
        self.limit.load(Ordering::Relaxed)
    }
    fn checked_out(&self) -> usize {
        self.checked_out.load(Ordering::Relaxed)
    }
    fn set_limit(&self, permits: u64) {
        let permits = clamp_permits(permits);
        let _resize = self.resize.lock().unwrap_or_else(|e| e.into_inner());
        let prev = self.limit.swap(permits, Ordering::SeqCst);
        if permits > prev {
            let growth = permits - prev;
            let cancelled = self.cancel_debt(growth);
            if growth > cancelled {
                self.sem.add_permits((growth - cancelled) as usize);
            }
        } else if permits < prev {
            let wanted = prev - permits;
            self.debt.fetch_add(wanted, Ordering::SeqCst);
            #[cfg(test)]
            if let Some(hook) =
                self.shrink_window_hook.lock().unwrap_or_else(|e| e.into_inner()).take()
            {
                hook();
            }
            let removed = self.sem.forget_permits(wanted as usize) as u64;
            let cancelled = self.cancel_debt(removed);
            if removed > cancelled {
                self.sem.add_permits((removed - cancelled) as usize);
            }
        }
    }
    fn cancel_debt(&self, max: u64) -> u64 {
        let mut cur = self.debt.load(Ordering::SeqCst);
        while cur != 0 && max != 0 {
            let take = cur.min(max);
            match self.debt.compare_exchange_weak(
                cur,
                cur - take,
                Ordering::SeqCst,
                Ordering::SeqCst,
            ) {
                Ok(_) => return take,
                Err(actual) => cur = actual,
            }
        }
        0
    }
    async fn acquire(self: &Arc<Self>, cutoff: Instant) -> Result<DebtAwarePermit, AdmissionError> {
        let permit = tokio::time::timeout_at(cutoff.into(), Arc::clone(&self.sem).acquire_owned())
            .await
            .map_err(|_| AdmissionError::Overloaded)?
            .map_err(|_| AdmissionError::Overloaded)?;
        self.checked_out.fetch_add(1, Ordering::Acquire);
        Ok(DebtAwarePermit { permit: Some(permit), owner: Arc::clone(self) })
    }
}
pub(crate) fn check_capacity_covers_batch(
    (c_name, c_val): (&str, u64),
    (q_name, q_val): (&str, u64),
    (b_name, b_val): (&str, u64),
) -> Result<(), String> {
    if c_val.saturating_add(q_val) >= b_val {
        return Ok(());
    }
    Err(format!(
        "{c_name} ({c_val}) + {q_name} ({q_val}) must be at least {b_name} ({b_val}): one batch's entries admit independently, so a smaller gate sheds part of every batch even on an idle server"
    ))
}
fn try_claim(counter: &AtomicUsize, cap: u64) -> bool {
    let mut cur = counter.load(Ordering::Relaxed);
    while (cur as u64) < cap {
        match counter.compare_exchange_weak(cur, cur + 1, Ordering::Acquire, Ordering::Relaxed) {
            Ok(_) => return true,
            Err(actual) => cur = actual,
        }
    }
    false
}
fn clamp_permits(p: u64) -> u64 {
    p.clamp(1, Semaphore::MAX_PERMITS as u64)
}
#[derive(Debug)]
struct DebtAwarePermit {
    permit: Option<OwnedSemaphorePermit>,
    owner: Arc<ResizableSemaphore>,
}
impl Drop for DebtAwarePermit {
    fn drop(&mut self) {
        if let Some(permit) = self.permit.take() {
            self.owner.checked_out.fetch_sub(1, Ordering::Release);
            if self.owner.cancel_debt(1) == 1 {
                permit.forget();
            }
        }
    }
}
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum AdmissionError {
    Overloaded,
}
pub(crate) struct AdmissionLimiter {
    in_flight: AtomicUsize,
    max_queue: AtomicU64,
    execution: Arc<ResizableSemaphore>,
    heavy: Arc<ResizableSemaphore>,
    heavy_in_flight: AtomicUsize,
}
impl AdmissionLimiter {
    pub(crate) fn new(max_concurrent: u64, max_queue: u64, heavy_max_concurrent: u64) -> Arc<Self> {
        let lim = Arc::new(Self {
            in_flight: AtomicUsize::new(0),
            max_queue: AtomicU64::new(max_queue),
            execution: Arc::new(ResizableSemaphore::new(max_concurrent)),
            heavy: Arc::new(ResizableSemaphore::new(heavy_max_concurrent)),
            heavy_in_flight: AtomicUsize::new(0),
        });
        lim.publish_limits();
        lim
    }
    fn capacity(&self) -> u64 {
        self.max_queue.load(Ordering::Relaxed).saturating_add(self.execution.limit())
    }
    fn heavy_capacity(&self) -> u64 {
        self.heavy
            .limit()
            .saturating_mul((self.max_queue() / self.execution.limit().max(1)).saturating_add(1))
    }
    pub(crate) fn max_concurrent(&self) -> u64 {
        self.execution.limit()
    }
    pub(crate) fn max_queue(&self) -> u64 {
        self.max_queue.load(Ordering::Relaxed)
    }
    pub(crate) fn heavy_max_concurrent(&self) -> u64 {
        self.heavy.limit()
    }
    pub(crate) fn in_flight(&self) -> usize {
        self.in_flight.load(Ordering::Relaxed)
    }
    pub(crate) fn executing(&self) -> usize {
        self.execution.checked_out()
    }
    pub(crate) fn heavy_executing(&self) -> usize {
        self.heavy.checked_out()
    }
    pub(crate) fn queued(&self) -> usize {
        self.in_flight().saturating_sub(self.executing())
    }
    pub(crate) fn set_max_concurrent(&self, p: u64) {
        self.execution.set_limit(p);
        self.publish_limits();
    }
    pub(crate) fn set_max_queue(&self, p: u64) {
        self.max_queue.store(p, Ordering::Relaxed);
        self.publish_limits();
    }
    pub(crate) fn set_heavy_max_concurrent(&self, p: u64) {
        self.heavy.set_limit(p);
        self.publish_limits();
    }
    fn publish_limits(&self) {
        ::metrics::gauge!("debug_trace_admission_max_concurrent").set(self.max_concurrent() as f64);
        ::metrics::gauge!("debug_trace_admission_max_queue").set(self.max_queue() as f64);
        ::metrics::gauge!("debug_trace_admission_heavy_max_concurrent")
            .set(self.heavy_max_concurrent() as f64);
    }
    fn try_admit(self: &Arc<Self>, method: &'static str) -> Option<InFlightGuard> {
        try_claim(&self.in_flight, self.capacity()).then(|| {
            ::metrics::gauge!("debug_trace.admission_in_flight", "method" => method).increment(1.0);
            InFlightGuard { limiter: Arc::clone(self), method }
        })
    }
    pub(crate) async fn acquire_execution(
        self: &Arc<Self>,
        method: &'static str,
        weight: TraceWeight,
        cutoff: Instant,
    ) -> Result<ExecutionPermit, AdmissionError> {
        let started = Instant::now();
        let heavy = if weight == TraceWeight::Heavy {
            let mut slot = try_claim(&self.heavy_in_flight, self.heavy_capacity())
                .then(|| HeavyGuard { limiter: Arc::clone(self), permit: None })
                .ok_or(AdmissionError::Overloaded)?;
            slot.permit = Some(self.heavy.acquire(cutoff).await?);
            ::metrics::gauge!("debug_trace_admission_heavy_executing").increment(1.0);
            Some(slot)
        } else {
            None
        };
        let _permit = self.execution.acquire(cutoff).await?;
        ::metrics::histogram!("debug_trace_admission_permit_wait_seconds")
            .record(started.elapsed().as_secs_f64());
        ::metrics::gauge!("debug_trace.admission_executing", "method" => method).increment(1.0);
        Ok(ExecutionPermit { _permit, heavy, method })
    }
}
struct HeavyGuard {
    limiter: Arc<AdmissionLimiter>,
    permit: Option<DebtAwarePermit>,
}
impl Drop for HeavyGuard {
    fn drop(&mut self) {
        if self.permit.take().is_some() {
            ::metrics::gauge!("debug_trace_admission_heavy_executing").decrement(1.0);
        }
        self.limiter.heavy_in_flight.fetch_sub(1, Ordering::Release);
    }
}
pub(crate) struct InFlightGuard {
    limiter: Arc<AdmissionLimiter>,
    method: &'static str,
}
impl Drop for InFlightGuard {
    fn drop(&mut self) {
        self.limiter.in_flight.fetch_sub(1, Ordering::Release);
        ::metrics::gauge!("debug_trace.admission_in_flight", "method" => self.method)
            .decrement(1.0);
    }
}
pub(crate) struct ExecutionPermit {
    _permit: DebtAwarePermit,
    heavy: Option<HeavyGuard>,
    method: &'static str,
}
impl std::fmt::Debug for ExecutionPermit {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ExecutionPermit").field("heavy", &self.heavy.is_some()).finish()
    }
}
impl Drop for ExecutionPermit {
    fn drop(&mut self) {
        ::metrics::gauge!("debug_trace.admission_executing", "method" => self.method)
            .decrement(1.0);
    }
}
#[derive(Clone)]
pub(crate) struct AdmissionLayer(Arc<AdmissionLimiter>);
impl AdmissionLayer {
    pub(crate) fn new(lim: Arc<AdmissionLimiter>) -> Self {
        Self(lim)
    }
}
impl<S> Layer<S> for AdmissionLayer {
    type Service = AdmissionService<S>;
    fn layer(&self, service: S) -> Self::Service {
        AdmissionService { service, limiter: Arc::clone(&self.0) }
    }
}
#[derive(Clone)]
pub(crate) struct AdmissionService<S> {
    service: S,
    limiter: Arc<AdmissionLimiter>,
}
impl<S> RpcServiceT for AdmissionService<S>
where
    S: RpcServiceT<MethodResponse = MethodResponse> + Clone + Send + Sync + 'static,
{
    type MethodResponse = MethodResponse;
    type NotificationResponse = S::NotificationResponse;
    type BatchResponse = S::BatchResponse;
    fn call<'a>(&self, req: Request<'a>) -> impl Future<Output = Self::MethodResponse> + Send + 'a {
        let method = metrics::method_label(req.method_name());
        if !metrics::is_gated(method) {
            return Either::Left(self.service.call(req));
        }
        let (service, limiter) = (self.service.clone(), Arc::clone(&self.limiter));
        Either::Right(async move {
            let Some(guard) = limiter.try_admit(method) else {
                metrics::record_admission_shed(method);
                return MethodResponse::error(req.id, queue_full_error())
                    .with_extensions(req.extensions);
            };
            let resp = service.call(req).await;
            drop(guard);
            resp
        })
    }
    fn notification<'a>(
        &self,
        n: Notification<'a>,
    ) -> impl Future<Output = Self::NotificationResponse> + Send + 'a {
        self.service.notification(n)
    }
    fn batch<'a>(&self, b: Batch<'a>) -> impl Future<Output = Self::BatchResponse> + Send + 'a {
        self.service.batch(b)
    }
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use super::*;
    use crate::{
        metrics::METHOD_DEBUG_TRACE_BLOCK_BY_NUMBER as M, rpc::middleware::test_support::far,
    };
    async fn hold(l: &Arc<AdmissionLimiter>, n: usize) -> Vec<ExecutionPermit> {
        let mut v = Vec::with_capacity(n);
        for _ in 0..n {
            v.push(l.acquire_execution(M, TraceWeight::Normal, far()).await.unwrap());
        }
        v
    }
    async fn drain_js<T: 'static>(mut js: tokio::task::JoinSet<T>, secs: u64) -> Vec<T> {
        tokio::time::timeout(Duration::from_secs(secs), async {
            let mut out = Vec::new();
            while let Some(j) = js.join_next().await {
                out.push(j.unwrap());
            }
            out
        })
        .await
        .expect("joinset timed out")
    }
    #[test]
    fn gate_capacity_and_saturation() {
        let l = AdmissionLimiter::new(2, 3, 1);
        let a: Vec<_> = (0..5).map(|_| l.try_admit(M)).collect();
        assert!(a.iter().all(Option::is_some) && l.try_admit(M).is_none());
        drop(a);
        assert_eq!(l.in_flight(), 0);
        let max = AdmissionLimiter::new(u64::MAX, u64::MAX, 1);
        assert!(max.capacity() == u64::MAX && max.try_admit(M).is_some());
        let zq = AdmissionLimiter::new(1, 0, 1);
        let _g = zq.try_admit(M).unwrap();
        assert!(zq.try_admit(M).is_none());
    }
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn wakeup_raise_heavy_subcap_and_cutoff() {
        let a = |l: &Arc<AdmissionLimiter>, w, dl| {
            let l = Arc::clone(l);
            async move { l.acquire_execution(M, w, dl).await }
        };
        let l = AdmissionLimiter::new(1, 64, 1);
        let mut tasks = tokio::task::JoinSet::new();
        for _ in 0..4 {
            let l = Arc::clone(&l);
            tasks.spawn(async move {
                for _ in 0..100 {
                    drop(l.acquire_execution(M, TraceWeight::Normal, far()).await.unwrap());
                    tokio::task::yield_now().await;
                }
            });
        }
        drain_js(tasks, 15).await;
        let held = a(&l, TraceWeight::Normal, far()).await.unwrap();
        let mut ws = tokio::task::JoinSet::new();
        for _ in 0..4 {
            ws.spawn(a(&l, TraceWeight::Normal, far()));
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
        l.set_max_concurrent(8);
        assert_eq!(drain_js(ws, 10).await.into_iter().map(Result::unwrap).count(), 4);
        drop(held);
        let lim = AdmissionLimiter::new(4, 8, 1);
        assert_eq!(lim.heavy_capacity(), 3);
        let _adm: Vec<_> = (0..12).map(|_| lim.try_admit(M).unwrap()).collect();
        let mut hw = tokio::task::JoinSet::new();
        for _ in 0..12 {
            hw.spawn(a(&lim, TraceWeight::Heavy, far()));
        }
        tokio::time::sleep(Duration::from_millis(80)).await;
        assert!(lim.heavy_executing() == 1 && lim.heavy_in_flight.load(Ordering::Relaxed) <= 3);
        let _ord = a(&lim, TraceWeight::Normal, far()).await.unwrap();
        hw.abort_all();
        let tight = AdmissionLimiter::new(1, 8, 1);
        let _b = a(&tight, TraceWeight::Normal, far()).await.unwrap();
        let dl = Instant::now() + Duration::from_millis(40);
        assert_eq!(
            a(&tight, TraceWeight::Heavy, dl).await.unwrap_err(),
            AdmissionError::Overloaded
        );
        assert_eq!(tight.heavy_executing(), 0);
    }
    fn check_budget(l: &AdmissionLimiter, avail: usize) {
        assert_eq!(
            (
                l.executing(),
                l.execution.debt.load(Ordering::SeqCst),
                l.execution.sem.available_permits()
            ),
            (0, 0, avail)
        );
    }
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_release_inside_the_shrink_window_leaks_no_permit() {
        let l = AdmissionLimiter::new(10, 64, 1);
        let mut held = hold(&l, 10).await;
        held.truncate(5);
        let released = held.pop().unwrap();
        *l.execution.shrink_window_hook.lock().unwrap() = Some(Box::new(move || drop(released)));
        l.set_max_concurrent(5);
        held.clear();
        check_budget(&l, 5);
    }
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn occupancy_stays_truthful_while_a_shrink_is_outstanding() {
        let l = AdmissionLimiter::new(4, 64, 4);
        let _a: Vec<_> = (0..4).map(|_| l.try_admit(M).unwrap()).collect();
        let mut held = hold(&l, 4).await;
        l.set_max_concurrent(1);
        assert_eq!((l.max_concurrent(), l.executing(), l.queued()), (1, 4, 0));
        held.pop();
        assert_eq!(l.executing(), 3);
        l.set_max_concurrent(4);
        held.clear();
        let _r = hold(&l, 4).await;
        assert_eq!(l.executing(), 4);
    }
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn concurrent_resizes_and_releases_keep_the_budget_exact() {
        let l = AdmissionLimiter::new(8, 64, 8);
        let mut tasks = tokio::task::JoinSet::new();
        for _ in 0..4 {
            let l = Arc::clone(&l);
            tasks.spawn(async move {
                for _ in 0..200 {
                    if let Ok(p) = l.acquire_execution(M, TraceWeight::Normal, far()).await {
                        tokio::task::yield_now().await;
                        drop(p);
                    }
                }
            });
        }
        let l2 = Arc::clone(&l);
        tasks.spawn(async move {
            for r in 0..200u64 {
                l2.set_max_concurrent(1 + r % 8);
                tokio::task::yield_now().await;
            }
        });
        drain_js(tasks, 20).await;
        l.set_max_concurrent(8);
        check_budget(&l, 8);
    }
}
