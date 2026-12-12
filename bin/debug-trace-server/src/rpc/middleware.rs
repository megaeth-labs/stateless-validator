//! RPC middleware executing JSON-RPC batch entries concurrently and tracking per-request
//! cancellation / framework rejections for the metrics accounting identity.
use std::{
    borrow::Cow,
    sync::{
        Arc,
        atomic::{AtomicBool, AtomicU64, Ordering},
    },
};

use jsonrpsee::{
    core::server::BatchResponseBuilder,
    server::middleware::rpc::{
        Batch, BatchEntry, MethodResponse, Notification, Request, RpcServiceT,
    },
};
use tokio::task::JoinSet;
use tower::Layer;

use crate::middleware::{CpuSampled, SpawnedCpuNanos};
pub(crate) const DEFAULT_BATCH_ITEM_CONCURRENCY: u32 = 16;
#[derive(Clone)]
pub(crate) struct ConcurrentBatchLayer {
    concurrency: usize,
    max_response_body_size: usize,
}
impl ConcurrentBatchLayer {
    pub(crate) fn new(concurrency: usize, max_response_body_size: usize) -> Self {
        Self { concurrency: concurrency.max(1), max_response_body_size }
    }
}
impl<S> Layer<S> for ConcurrentBatchLayer {
    type Service = ConcurrentBatch<S>;
    fn layer(&self, service: S) -> Self::Service {
        ConcurrentBatch {
            service,
            concurrency: self.concurrency,
            max_response_body_size: self.max_response_body_size,
        }
    }
}
fn owned_request(req: Request<'_>) -> Request<'static> {
    let mut owned = Request::owned(
        req.method.into_owned(),
        req.params.map(Cow::into_owned),
        req.id.into_owned(),
    );
    owned.extensions = req.extensions;
    owned
}
fn owned_notification(n: Notification<'_>) -> Notification<'static> {
    let mut owned = Notification::new(
        Cow::Owned(n.method.into_owned()),
        n.params.map(|p| Cow::Owned(p.into_owned())),
    );
    owned.extensions = n.extensions;
    owned
}
fn stamp_entry_cpu(mut rp: MethodResponse, cpu: &AtomicU64) -> MethodResponse {
    rp.extensions_mut().insert(SpawnedCpuNanos(cpu.load(Ordering::Relaxed)));
    rp
}
struct CancelGuard {
    method: Option<&'static str>,
    server_abort: Option<Arc<AtomicBool>>,
}
impl CancelGuard {
    fn new(method: &'static str, server_abort: Option<Arc<AtomicBool>>) -> Self {
        Self { method: Some(method), server_abort }
    }
    fn settle(mut self) {
        self.method = None;
    }
    fn drop_outcome(&self) -> Option<&'static str> {
        self.method
            .filter(|_| !self.server_abort.as_ref().is_some_and(|f| f.load(Ordering::Relaxed)))
    }
}
impl Drop for CancelGuard {
    fn drop(&mut self) {
        if let Some(m) = self.drop_outcome() {
            ::metrics::counter!("debug_trace_requests_cancelled_total", "method" => m).increment(1);
        }
    }
}
fn settle_response(rp: &MethodResponse, handler_reported: bool, guard: CancelGuard) {
    use jsonrpsee::types::error::{
        INVALID_PARAMS_CODE, INVALID_REQUEST_CODE, METHOD_NOT_FOUND_CODE, OVERSIZED_RESPONSE_CODE,
        PARSE_ERROR_CODE,
    };
    if rp.is_error() &&
        !handler_reported &&
        let Some(method) = guard.drop_outcome()
    {
        match rp.as_error_code() {
            Some(
                PARSE_ERROR_CODE |
                INVALID_REQUEST_CODE |
                METHOD_NOT_FOUND_CODE |
                INVALID_PARAMS_CODE,
            ) |
            None => crate::metrics::record_framework_rejection(method),
            Some(OVERSIZED_RESPONSE_CODE) => {
                ::metrics::counter!("debug_trace_response_oversized_total", "method" => method)
                    .increment(1);
            }
            Some(_) => {
                crate::metrics::record_rpc_error(method, crate::metrics::ErrorReason::Unattributed)
            }
        }
    }
    guard.settle();
}
async fn run_tracked(
    method: &'static str,
    abort: Option<Arc<AtomicBool>>,
    fut: impl Future<Output = MethodResponse>,
) -> MethodResponse {
    let guard = CancelGuard::new(method, abort);
    let (rp, reported) = crate::metrics::track_handler_errors(fut).await;
    settle_response(&rp, reported, guard);
    rp
}
#[derive(Clone)]
pub(crate) struct ConcurrentBatch<S> {
    service: S,
    concurrency: usize,
    max_response_body_size: usize,
}
impl<S> RpcServiceT for ConcurrentBatch<S>
where
    S: RpcServiceT<MethodResponse = MethodResponse, NotificationResponse = MethodResponse>
        + Clone
        + Send
        + 'static,
{
    type MethodResponse = MethodResponse;
    type NotificationResponse = MethodResponse;
    type BatchResponse = MethodResponse;
    fn call<'a>(&self, req: Request<'a>) -> impl Future<Output = Self::MethodResponse> + Send + 'a {
        let method = crate::metrics::method_label(req.method_name());
        run_tracked(method, None, self.service.call(req))
    }
    fn notification<'a>(
        &self,
        n: Notification<'a>,
    ) -> impl Future<Output = Self::NotificationResponse> + Send + 'a {
        self.service.notification(n)
    }
    fn batch<'a>(&self, batch: Batch<'a>) -> impl Future<Output = Self::BatchResponse> + Send + 'a {
        let (service, concurrency) = (self.service.clone(), self.concurrency);
        let mut batch_rp = BatchResponseBuilder::new_with_limit(self.max_response_body_size);
        ::metrics::histogram!("debug_trace.batch_size").record(batch.len() as f64);
        async move {
            let (mut got_notif, mut entries) = (false, batch.into_iter());
            let (entry_cpu, server_abort) =
                (Arc::new(AtomicU64::new(0)), Arc::new(AtomicBool::new(false)));
            let mut tasks = JoinSet::new();
            loop {
                while tasks.len() < concurrency {
                    let Some(entry) = entries.next() else { break };
                    match entry {
                        Ok(BatchEntry::Call(req)) => {
                            let (svc, m, abort, req) = (
                                service.clone(),
                                crate::metrics::method_label(req.method_name()),
                                server_abort.clone(),
                                owned_request(req),
                            );
                            tasks.spawn(CpuSampled::new(async move { Some(run_tracked(m, Some(abort), svc.call(req)).await) }, entry_cpu.clone()));
                        }
                        Ok(BatchEntry::Notification(n)) => {
                            let (svc, n) = (service.clone(), owned_notification(n));
                            tasks.spawn(CpuSampled::new(
                                async move {
                                    svc.notification(n).await;
                                    None
                                },
                                entry_cpu.clone(),
                            ));
                        }
                        Err(err) => {
                            crate::metrics::record_framework_rejection("unknown");
                            let (err, id) = err.into_parts();
                            if let Err(err) = batch_rp.append(MethodResponse::error(id, err)) {
                                server_abort.store(true, Ordering::Relaxed);
                                return stamp_entry_cpu(err, &entry_cpu);
                            }
                        }
                    }
                }
                match tasks.join_next().await {
                    Some(Ok(Some(rp))) => {
                        if let Err(err) = batch_rp.append(rp) {
                            server_abort.store(true, Ordering::Relaxed);
                            return stamp_entry_cpu(err, &entry_cpu);
                        }
                    }
                    Some(Ok(None)) => got_notif = true,
                    Some(Err(e)) if e.is_panic() => std::panic::resume_unwind(e.into_panic()),
                    Some(Err(_)) => {}
                    None => break,
                }
            }
            let rp = if batch_rp.is_empty() && got_notif {
                MethodResponse::notification()
            } else {
                MethodResponse::from_batch(batch_rp.finish())
            };
            stamp_entry_cpu(rp, &entry_cpu)
        }
    }
}

#[cfg(test)]
pub(crate) mod test_support {
    use std::net::SocketAddr;

    use serde_json::Value;
    pub(crate) async fn post_text(addr: SocketAddr, body: String) -> String {
        reqwest::Client::new()
            .post(format!("http://{addr}"))
            .header("content-type", "application/json")
            .body(body)
            .send()
            .await
            .unwrap()
            .text()
            .await
            .unwrap()
    }
    pub(crate) async fn post_raw(addr: SocketAddr, body: String) -> Value {
        serde_json::from_str(&post_text(addr, body).await).unwrap()
    }
    pub(crate) fn far() -> std::time::Instant {
        std::time::Instant::now() + std::time::Duration::from_secs(30)
    }
}

#[cfg(test)]
mod tests {
    use std::{
        collections::HashMap,
        net::SocketAddr,
        time::{Duration, Instant},
    };

    use jsonrpsee::{
        RpcModule,
        server::{Server, ServerHandle, middleware::rpc::RpcServiceBuilder},
        types::ErrorObjectOwned,
    };
    use metrics_util::debugging::{DebugValue, DebuggingRecorder, Snapshotter};
    use serde_json::json;

    use super::{test_support::*, *};
    use crate::{
        metrics::{self, ErrorReason},
        rpc::admission::{AdmissionLayer, AdmissionLimiter, QUEUE_FULL_CODE, QUEUE_FULL_MESSAGE},
    };
    const SLOW_MS: u64 = 150;
    const SPIN_MS: u64 = 30;
    const SHAPE: &str = "debug_trace_request_shape_total";
    const SERVED: &str = "debug_trace.rpc_requests_total";
    const ERRORS: &str = "debug_trace_rpc_errors_total";
    const CANCELLED: &str = "debug_trace_requests_cancelled_total";
    type Acc = HashMap<(String, Vec<(String, String)>), u64>;
    fn drain(snap: &Snapshotter, acc: &mut Acc) {
        for (ck, _, _, val) in snap.snapshot().into_vec() {
            if let DebugValue::Counter(v) = val {
                let k = ck.key();
                let ls = k.labels().map(|l| (l.key().into(), l.value().into())).collect();
                *acc.entry((k.name().into(), ls)).or_default() += v;
            }
        }
    }
    fn read(acc: &Acc, metric: &str, labels: &[(&str, &str)]) -> u64 {
        acc.iter()
            .filter(|((n, ls), _)| {
                n == metric &&
                    labels.iter().all(|(lk, lv)| ls.iter().any(|(k, v)| k == lk && v == lv))
            })
            .map(|(_, v)| *v)
            .sum()
    }
    async fn spawn_srv(
        m: RpcModule<()>,
        conc: usize,
        max_body: usize,
        lim: Option<Arc<AdmissionLimiter>>,
    ) -> (SocketAddr, ServerHandle) {
        let rpc_mw = RpcServiceBuilder::new()
            .layer(ConcurrentBatchLayer::new(conc, max_body))
            .option_layer(lim.map(AdmissionLayer::new));
        let http_mw = tower::ServiceBuilder::new().layer(crate::middleware::TimingSizeLayer);
        let srv = Server::builder()
            .set_rpc_middleware(rpc_mw)
            .set_http_middleware(http_mw)
            .build("127.0.0.1:0")
            .await
            .unwrap();
        (srv.local_addr().unwrap(), srv.start(m))
    }
    fn test_module() -> RpcModule<()> {
        let mut m = RpcModule::new(());
        m.register_async_method("slow", |_, _, _| async {
            tokio::time::sleep(Duration::from_millis(SLOW_MS)).await;
            "done"
        })
        .unwrap();
        m.register_async_method(
            "echo",
            |p, _, _| async move { p.one::<String>().unwrap_or_default() },
        )
        .unwrap();
        m.register_async_method("busy", |_, _, _| async {
            std::thread::sleep(Duration::from_millis(SLOW_MS));
            "done"
        })
        .unwrap();
        m.register_async_method("spin", |_, _, _| async {
            let s = crate::middleware::thread_cpu_time();
            while crate::middleware::thread_cpu_time().saturating_sub(s) <
                Duration::from_millis(SPIN_MS)
            {
                std::hint::black_box(0u64);
            }
            "done"
        })
        .unwrap();
        m
    }
    fn admission_module() -> RpcModule<()> {
        let mut m = RpcModule::new(());
        m.register_async_method(metrics::METHOD_TRACE_BLOCK, |_, _, _| async {
            metrics::record_request_shape(metrics::METHOD_TRACE_BLOCK, "default");
            tokio::time::sleep(Duration::from_millis(SLOW_MS)).await;
            metrics::record_rpc_request(metrics::METHOD_TRACE_BLOCK, 0.001);
            "ok"
        })
        .unwrap();
        m.register_async_method(metrics::METHOD_DEBUG_GET_CACHE_STATUS, |_, _, _| async {
            metrics::record_request_shape(metrics::METHOD_DEBUG_GET_CACHE_STATUS, "default");
            metrics::record_rpc_request(metrics::METHOD_DEBUG_GET_CACHE_STATUS, 0.001);
            "status"
        })
        .unwrap();
        m.register_alias(
            metrics::TIMED_METHOD_DEBUG_GET_CACHE_STATUS,
            metrics::METHOD_DEBUG_GET_CACHE_STATUS,
        )
        .unwrap();
        m
    }
    fn rpc_call(method: &str) -> String {
        json!({"jsonrpc": "2.0", "id": 1, "method": method, "params": []}).to_string()
    }
    fn batch_of(method: &str, n: u64) -> String {
        serde_json::to_string(
            &(1..=n)
                .map(|id| json!({"jsonrpc":"2.0","id":id,"method":method,"params":[]}))
                .collect::<Vec<_>>(),
        )
        .unwrap()
    }
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn concurrent_batch_cpu_accounting_sequential_and_tail_semantics() {
        let (addr, _h) = spawn_srv(test_module(), 16, u32::MAX as usize, None).await;
        let t0 = Instant::now();
        assert_eq!(post_raw(addr, batch_of("busy", 6)).await.as_array().unwrap().len(), 6);
        assert!(t0.elapsed() < Duration::from_millis(5 * SLOW_MS));
        let resp = reqwest::Client::new()
            .post(format!("http://{addr}"))
            .header("content-type", "application/json")
            .body(batch_of("spin", 3))
            .send()
            .await
            .unwrap();
        let cpu_ns: u64 = resp
            .headers()
            .get(crate::middleware::TIMING_HEADER_NAME)
            .unwrap()
            .to_str()
            .unwrap()
            .parse()
            .unwrap();
        assert!(cpu_ns >= (3 * SPIN_MS - 5) * 1_000_000, "cpu_ns={cpu_ns}");
        let (seq_addr, _h2) = spawn_srv(test_module(), 1, u32::MAX as usize, None).await;
        let t0 = Instant::now();
        let ids: Vec<u64> = post_raw(seq_addr, batch_of("slow", 3))
            .await
            .as_array()
            .unwrap()
            .iter()
            .map(|i| i["id"].as_u64().unwrap())
            .collect();
        assert!(ids == vec![1, 2, 3] && t0.elapsed() >= Duration::from_millis(3 * SLOW_MS));
        let (cap_addr, _h3) = spawn_srv(test_module(), 16, 128, None).await;
        let big = json!([{"jsonrpc":"2.0","id":1,"method":"echo","params":["x".repeat(200)]}]);
        assert!(post_raw(cap_addr, big.to_string()).await["error"]["code"].is_i64());
        let bare = Server::builder().build("127.0.0.1:0").await.unwrap();
        let (bare_addr, _hb) = (bare.local_addr().unwrap(), bare.start(test_module()));
        for body in ["[]", r#"[{"jsonrpc":"2.0","method":"echo","params":["x"]}]"#] {
            assert_eq!(post_text(addr, body.into()).await, post_text(bare_addr, body.into()).await);
        }
    }
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn batch_entries_gated_individually_and_exempt_method_stays_up() {
        let lim = AdmissionLimiter::new(1, 0, 1);
        let (addr, _h) =
            spawn_srv(admission_module(), 4, u32::MAX as usize, Some(Arc::clone(&lim))).await;
        let rp = post_raw(addr, batch_of("trace_block", 4)).await;
        let es = rp.as_array().unwrap();
        let shed = es.iter().filter(|e| e["error"]["code"] == json!(QUEUE_FULL_CODE)).count();
        let served = es.iter().filter(|e| e["result"].is_string()).count();
        assert!(served >= 1 && shed >= 1 && served + shed == 4);
        let call = rpc_call("trace_block");
        let held = tokio::spawn(post_raw(addr, call.clone()));
        tokio::time::sleep(Duration::from_millis(SLOW_MS / 4)).await;
        let shed_rp = post_raw(addr, call).await;
        assert_eq!(
            (&shed_rp["error"]["code"], &shed_rp["error"]["message"]),
            (&json!(QUEUE_FULL_CODE), &json!(QUEUE_FULL_MESSAGE))
        );
        for ex in ["debug_getCacheStatus", "timed_debug_getCacheStatus"] {
            assert_eq!(post_raw(addr, rpc_call(ex)).await["result"], json!("status"));
        }
        held.await.unwrap();
    }
    #[test]
    fn admission_shed_keeps_the_identity_closed() {
        let (rec, mut acc) = (DebuggingRecorder::new(), Acc::new());
        let snap = rec.snapshotter();
        let rt = tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap();
        ::metrics::with_local_recorder(&rec, || {
            rt.block_on(async {
                let (addr, _h) = spawn_srv(
                    admission_module(),
                    4,
                    u32::MAX as usize,
                    Some(AdmissionLimiter::new(1, 0, 1)),
                )
                .await;
                let call = rpc_call("trace_block");
                for c in
                    (0..4).map(|_| tokio::spawn(post_raw(addr, call.clone()))).collect::<Vec<_>>()
                {
                    c.await.unwrap();
                }
            })
        });
        drain(&snap, &mut acc);
        let shed = read(&acc, SHAPE, &[("method", "trace_block"), ("shape", "shed")]);
        assert!(
            shed >= 1 &&
                shed == read(
                    &acc,
                    ERRORS,
                    &[("method", "trace_block"), ("reason", "overloaded")]
                )
        );
        assert_eq!(read(&acc, ERRORS, &[("reason", "unattributed")]), 0);
        let m = [("method", "trace_block")];
        assert_eq!(
            read(&acc, SHAPE, &m),
            read(&acc, SERVED, &m) + read(&acc, ERRORS, &m) + read(&acc, CANCELLED, &m)
        );
    }
    #[test]
    fn accounting_identity_holds_end_to_end() {
        let (rec, mut acc) = (DebuggingRecorder::new(), Acc::new());
        let snap = rec.snapshotter();
        let rt = tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap();
        ::metrics::with_local_recorder(&rec, || {
            rt.block_on(async {
            let mut m = RpcModule::new(());
            m.register_async_method(metrics::METHOD_TRACE_BLOCK, |_, _, _| async {
                metrics::record_request_shape(metrics::METHOD_TRACE_BLOCK, "default");
                metrics::record_rpc_request(metrics::METHOD_TRACE_BLOCK, 0.001);
                "ok"
            }).unwrap();
            m.register_async_method(metrics::METHOD_TRACE_TRANSACTION, |_, _, _| async {
                metrics::record_request_shape(metrics::METHOD_TRACE_TRANSACTION, "default");
                metrics::record_rpc_error(metrics::METHOD_TRACE_TRANSACTION, ErrorReason::NotFound);
                Err::<&str, _>(ErrorObjectOwned::owned(-32001, "not found", None::<()>))
            }).unwrap();
            m.register_async_method(metrics::METHOD_DEBUG_TRACE_TRANSACTION, |_, _, _| async {
                metrics::record_request_shape(metrics::METHOD_DEBUG_TRACE_TRANSACTION, "default");
                Err::<&str, _>(ErrorObjectOwned::owned(-32000, "boom", None::<()>))
            }).unwrap();
            m.register_async_method(metrics::METHOD_DEBUG_TRACE_BLOCK_BY_NUMBER, |_, _, _| async {
                metrics::record_request_shape(metrics::METHOD_DEBUG_TRACE_BLOCK_BY_NUMBER, "default");
                tokio::time::sleep(Duration::from_secs(30)).await;
                "never"
            }).unwrap();
            let (addr, _h) = spawn_srv(m, 16, u32::MAX as usize, None).await;
            for method in ["trace_block", "trace_transaction", "debug_traceTransaction", "nope"] { post_text(addr, rpc_call(method)).await; }
            post_text(addr, r#"[{"jsonrpc":"2.0","id":1,"method":"trace_block","params":[]},{"jsonrpc":"2.0","id":2,"method":"nope","params":[]},42,{"jsonrpc":"2.0","method":"trace_block","params":[]}]"#.into()).await;
            let _ = reqwest::Client::new().post(format!("http://{addr}")).timeout(Duration::from_millis(100)).header("content-type", "application/json").body(rpc_call("debug_traceBlockByNumber")).send().await;
            let dl = Instant::now() + Duration::from_secs(10);
            loop {
                drain(&snap, &mut acc);
                if read(&acc, CANCELLED, &[("method", "debug_traceBlockByNumber")]) > 0 { break; }
                assert!(Instant::now() < dl, "cancellation was never recorded");
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        });
        drain(&snap, &mut acc);
        assert_eq!(
            read(&acc, ERRORS, &[("method", "trace_transaction"), ("reason", "not_found")]),
            1
        );
        assert_eq!(
            read(&acc, ERRORS, &[("method", "debug_traceTransaction"), ("reason", "unattributed")]),
            1
        );
        assert_eq!(read(&acc, SHAPE, &[("method", "unknown"), ("shape", "rejected")]), 3);
        assert_eq!(read(&acc, ERRORS, &[("method", "unknown"), ("reason", "rejected")]), 3);
        for method in [
            "trace_block",
            "trace_transaction",
            "debug_traceTransaction",
            "debug_traceBlockByNumber",
            "unknown",
        ] {
            let m = [("method", method)];
            let s = read(&acc, SHAPE, &m);
            assert!(
                s > 0 &&
                    s == read(&acc, SERVED, &m) +
                        read(&acc, ERRORS, &m) +
                        read(&acc, CANCELLED, &m)
            );
        }
    }
}
