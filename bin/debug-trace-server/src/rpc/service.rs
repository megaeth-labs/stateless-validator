//! RPC method definitions and request handlers for `debug_*` and `trace_*`.
use std::{
    fmt,
    sync::{
        Arc,
        atomic::{AtomicU64, Ordering},
    },
    time::{Duration, Instant},
};

use alloy_primitives::B256;
use alloy_rpc_types_eth::BlockNumberOrTag;
use alloy_rpc_types_trace::geth::GethDebugTracingOptions;
use dashmap::DashMap;
use jsonrpsee::{core::RpcResult, proc_macros::rpc, types::ErrorObjectOwned};
use rustc_hash::FxBuildHasher;
use stateless_core::chain_spec::ChainSpec;
use tracing::{trace, warn};

use super::admission::{AdmissionError, AdmissionLimiter, ExecutionPermit};
use crate::{
    data_provider::{
        BlockData, DataProvider, DataProviderError, SLOW_STAGE_THRESHOLD_MS, TimeoutStage,
    },
    metrics::{
        self, CacheStats, ErrorReason, METHOD_DEBUG_TRACE_BLOCK_BY_HASH,
        METHOD_DEBUG_TRACE_BLOCK_BY_NUMBER, METHOD_DEBUG_TRACE_TRANSACTION, METHOD_TRACE_BLOCK,
        METHOD_TRACE_TRANSACTION,
    },
    raw_json::{BoundedJsonError, RawJson},
    response_cache::{CachedResource, RequestShape, ResponseCache, ResponseVariant, TraceWeight},
    tracing_executor::TraceError,
};
const SLOW_REQUEST_THRESHOLD: Duration = Duration::from_secs(5);
const ERROR_CODE_INTERNAL: i32 = -32000;
const ERROR_CODE_NOT_FOUND: i32 = -32001;
#[rpc(server, namespace = "debug")]
pub trait DebugTraceRpc {
    #[method(name = "traceBlockByNumber")]
    async fn trace_block_by_number(
        &self,
        block_number: BlockNumberOrTag,
        opts: Option<GethDebugTracingOptions>,
    ) -> RpcResult<RawJson>;
    #[method(name = "traceBlockByHash")]
    async fn trace_block_by_hash(
        &self,
        block_hash: B256,
        opts: Option<GethDebugTracingOptions>,
    ) -> RpcResult<RawJson>;
    #[method(name = "traceTransaction")]
    async fn trace_transaction(
        &self,
        tx_hash: B256,
        opts: Option<GethDebugTracingOptions>,
    ) -> RpcResult<RawJson>;
    #[method(name = "getCacheStatus")]
    async fn get_cache_status(&self) -> RpcResult<serde_json::Value>;
}
#[rpc(server, namespace = "trace")]
pub trait TraceRpc {
    #[method(name = "block")]
    async fn trace_block(&self, block_number: BlockNumberOrTag) -> RpcResult<RawJson>;
    #[method(name = "transaction")]
    async fn trace_parity_transaction(&self, tx_hash: B256) -> RpcResult<RawJson>;
}
#[derive(Clone, Copy)]
enum WatchDogParam {
    Tag(BlockNumberOrTag),
    Hash(B256),
}
impl fmt::Display for WatchDogParam {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Tag(t) => write!(f, "{t}"),
            Self::Hash(h) => write!(f, "{h}"),
        }
    }
}
type WatchMap = Arc<DashMap<u64, (&'static str, WatchDogParam, Instant), FxBuildHasher>>;
#[derive(Clone)]
pub struct RpcWatchDog {
    active: WatchMap,
    next_id: Arc<AtomicU64>,
}
impl RpcWatchDog {
    pub fn new() -> Self {
        Self {
            active: Arc::new(DashMap::with_hasher(FxBuildHasher)),
            next_id: Arc::new(AtomicU64::new(0)),
        }
    }
    fn start(&self, method: &'static str, params: WatchDogParam) -> WatchDogGuard {
        let id = self.next_id.fetch_add(1, Ordering::Relaxed);
        self.active.insert(id, (method, params, Instant::now()));
        ::metrics::gauge!("debug_trace.inflight_requests", "scope" => "global").increment(1.0);
        WatchDogGuard(Arc::clone(&self.active), id)
    }
    pub async fn run_checker(&self, interval: Duration, warn_threshold: Duration) {
        loop {
            tokio::time::sleep(interval).await;
            let now = Instant::now();
            for e in self.active.iter() {
                let (m, p, s) = e.value();
                if now.duration_since(*s) > warn_threshold {
                    warn!(method = %m, params = %p, elapsed_secs = now.duration_since(*s).as_secs(), "Long-running RPC request detected");
                }
            }
        }
    }
}
struct WatchDogGuard(WatchMap, u64);
impl Drop for WatchDogGuard {
    fn drop(&mut self) {
        self.0.remove(&self.1);
        ::metrics::gauge!("debug_trace.inflight_requests", "scope" => "global").decrement(1.0);
    }
}
#[derive(Clone)]
pub struct RpcContext {
    data_provider: Arc<DataProvider>,
    chain_spec: Arc<ChainSpec>,
    response_cache: Option<ResponseCache>,
    watch_dog: RpcWatchDog,
    admission: Option<Arc<AdmissionLimiter>>,
    max_response_size: usize,
}
impl RpcContext {
    pub fn new(
        data_provider: Arc<DataProvider>,
        chain_spec: Arc<ChainSpec>,
        response_cache: Option<ResponseCache>,
        admission: Option<Arc<AdmissionLimiter>>,
        max_response_size: usize,
    ) -> Self {
        Self {
            data_provider,
            chain_spec,
            response_cache,
            watch_dog: RpcWatchDog::new(),
            admission,
            max_response_size,
        }
    }
    pub fn watch_dog(&self) -> &RpcWatchDog {
        &self.watch_dog
    }
    pub fn into_rpc_module(self) -> eyre::Result<jsonrpsee::server::RpcModule<()>> {
        let mut m = jsonrpsee::server::RpcModule::new(());
        m.merge(DebugTraceRpcServer::into_rpc(self.clone()))?;
        m.merge(TraceRpcServer::into_rpc(self))?;
        for &(alias, existing) in metrics::TIMED_METHOD_ALIASES {
            m.register_alias(alias, existing)?;
        }
        Ok(m)
    }
    fn trace_err(&self, m: &'static str, bh: &B256, err: TraceError) -> ErrorObjectOwned {
        metrics::record_rpc_error(m, ErrorReason::TraceFailed);
        if matches!(err, TraceError::Data(_)) && self.data_provider.evict_block_data(bh) {
            ::metrics::counter!("debug_trace.block_data_evictions_total", "method" => m)
                .increment(1);
        }
        rpc_err(format!("Trace execution failed: {err}"))
    }
    async fn acquire_execution(
        &self,
        m: &'static str,
        w: TraceWeight,
        dl: Instant,
    ) -> Result<Option<ExecutionPermit>, ErrorObjectOwned> {
        let Some(lim) = &self.admission else { return Ok(None) };
        lim.acquire_execution(m, w, self.data_provider.permit_cutoff(dl)).await.map(Some).map_err(
            |AdmissionError::Overloaded| {
                metrics::record_rpc_error(m, ErrorReason::Overloaded);
                super::admission::queue_full_error()
            },
        )
    }
    #[allow(clippy::too_many_arguments)]
    async fn serve_block_by_number(
        &self,
        m: &'static str,
        res: CachedResource,
        var: Option<ResponseVariant>,
        w: TraceWeight,
        start: Instant,
        bn: BlockNumberOrTag,
        f: impl FnOnce(&BlockData) -> Result<RawJson, TraceError>,
    ) -> RpcResult<RawJson> {
        let (dl, t0) = (self.data_provider.fetch_deadline(), Instant::now());
        let (num, tag_h) =
            self.data_provider.resolve_block_number(bn, dl).await.map_err(|e| dp_fail(m, &e))?;
        let r_ms = t0.elapsed().as_millis();
        tracing::Span::current().record("block_number", num);
        let t1 = Instant::now();
        let hash = match tag_h {
            Some(h) => h,
            None => self
                .data_provider
                .resolve_canonical_hash(num, dl)
                .await
                .map_err(|e| dp_fail(m, &e))?,
        };
        let h_ms = t1.elapsed().as_millis();
        if let Some(hit) = check_cache(&self.response_cache, res, hash, var, m, start) {
            return Ok(hit);
        }
        let _p = self.acquire_execution(m, w, dl).await?;
        let t2 = Instant::now();
        let data = self
            .data_provider
            .get_block_data(hash, Some(num), dl)
            .await
            .map_err(|e| dp_fail(m, &e))?;
        let f_ms = t2.elapsed().as_millis();
        if r_ms.max(h_ms).max(f_ms) >= SLOW_STAGE_THRESHOLD_MS {
            warn!(
                method = m,
                block_number = num,
                resolve_ms = r_ms as u64,
                resolve_hash_ms = h_ms as u64,
                fetch_data_ms = f_ms as u64,
                "by-number lookup slow stages"
            );
        }
        self.finish_block_trace(m, res, var, &data, start, f)
    }
    fn trace_block_geth(
        &self,
        d: &BlockData,
        opts: GethDebugTracingOptions,
    ) -> Result<RawJson, TraceError> {
        crate::tracing_executor::trace_block_json(
            &self.chain_spec,
            &d.block,
            &d.witness,
            &d.contracts,
            opts,
            self.max_response_size,
        )
    }
    fn finish_block_trace(
        &self,
        m: &'static str,
        res: CachedResource,
        var: Option<ResponseVariant>,
        data: &BlockData,
        start: Instant,
        f: impl FnOnce(&BlockData) -> Result<RawJson, TraceError>,
    ) -> RpcResult<RawJson> {
        let json = compute_block_trace_json(data, m, self.max_response_size, || f(data))
            .map_err(|e| self.trace_err(m, &data.block.header.hash, e))?;
        if let (Some(cache), Some(v)) = (&self.response_cache, var) {
            let t = Instant::now();
            cache.insert(res, data.block.header.hash, v, &json);
            if t.elapsed().as_millis() >= SLOW_STAGE_THRESHOLD_MS {
                warn!(method = m, block_hash = %data.block.header.hash, "slow response-cache insert");
            }
        }
        record_completion(m, data.block.header.number, start);
        Ok(json)
    }
    fn finish_tx_trace<T: serde::Serialize>(
        &self,
        m: &'static str,
        data: &BlockData,
        start: Instant,
        run: impl FnOnce() -> Result<T, TraceError>,
    ) -> RpcResult<RawJson> {
        let t0 = Instant::now();
        let res = run().map_err(|e| self.trace_err(m, &data.block.header.hash, e))?;
        ::metrics::histogram!("debug_trace.evm_execution_seconds", "method" => m)
            .record(t0.elapsed().as_secs_f64());
        ::metrics::histogram!("debug_trace.evm_block_tx_count", "method" => m).record(1.0);
        let json = serialize_reply(&res, m, self.max_response_size)?;
        record_completion(m, data.block.header.number, start);
        Ok(json)
    }
}
fn rpc_err(msg: String) -> ErrorObjectOwned {
    ErrorObjectOwned::owned(ERROR_CODE_INTERNAL, msg, None::<()>)
}
pub(crate) fn invalid_params_err(msg: impl Into<String>) -> ErrorObjectOwned {
    ErrorObjectOwned::owned(jsonrpsee::types::error::INVALID_PARAMS_CODE, msg.into(), None::<()>)
}
fn classify_and_gate(
    m: &'static str,
    opts: &GethDebugTracingOptions,
) -> Result<(Option<ResponseVariant>, TraceWeight), ErrorObjectOwned> {
    let sh = RequestShape::classify(opts);
    metrics::record_request_shape(m, sh.label());
    let msg = match &sh {
        RequestShape::Cacheable(_) | RequestShape::Bypass(_) => {
            return Ok((sh.cache_variant(), sh.weight()))
        }
        RequestShape::InvalidTracerConfig { label, error } => {
            format!("invalid tracerConfig for {label}: {error}")
        }
        RequestShape::Unsupported { label } => format!("unsupported tracer: {label}"),
    };
    metrics::record_rpc_error(m, ErrorReason::InvalidParams);
    Err(invalid_params_err(msg))
}
fn classify_dp_err(e: &DataProviderError) -> (ErrorReason, ErrorObjectOwned) {
    let nf = |r| (r, ErrorObjectOwned::owned(ERROR_CODE_NOT_FOUND, e.to_string(), None::<()>));
    match e {
        DataProviderError::Timeout { stage: TimeoutStage::Witness, .. } => {
            nf(ErrorReason::DeadlineWitness)
        }
        DataProviderError::Timeout { stage: TimeoutStage::Block, .. } => {
            nf(ErrorReason::DeadlineBlock)
        }
        DataProviderError::TransactionNotFound(_) | DataProviderError::TransactionPending(_) => {
            nf(ErrorReason::NotFound)
        }
        DataProviderError::UnsupportedBlockTag(_) => {
            (ErrorReason::InvalidParams, invalid_params_err(e.to_string()))
        }
        DataProviderError::Internal(_) => (ErrorReason::Internal, rpc_err("internal error".into())),
    }
}
fn dp_fail(m: &str, e: &DataProviderError) -> ErrorObjectOwned {
    let (r, err) = classify_dp_err(e);
    metrics::record_rpc_error(m, r);
    err
}
fn oversized_msg(m: &'static str, bytes: usize, max: usize) -> String {
    ::metrics::counter!("debug_trace_response_oversized_total", "method" => m).increment(1);
    warn!(
        method = m,
        response_bytes = bytes,
        max_response_size = max,
        "discarded oversized response"
    );
    format!(
        "response of {bytes} bytes exceeds the {max}-byte limit; use a lighter tracer, or request fewer blocks per batch"
    )
}
fn compute_block_trace_json(
    data: &BlockData,
    m: &'static str,
    max: usize,
    run: impl FnOnce() -> Result<RawJson, TraceError>,
) -> Result<RawJson, TraceError> {
    let t0 = Instant::now();
    let json = match run() {
        Ok(j) if j.byte_len() > max => {
            return Err(TraceError::Request(oversized_msg(m, j.byte_len(), max)))
        }
        Ok(j) => j,
        Err(TraceError::Oversized { bytes, max }) => {
            return Err(TraceError::Request(oversized_msg(m, bytes, max)))
        }
        Err(e) => return Err(e),
    };
    let dt = t0.elapsed();
    ::metrics::histogram!("debug_trace.evm_execution_seconds", "method" => m)
        .record(dt.as_secs_f64());
    ::metrics::histogram!("debug_trace.evm_block_tx_count", "method" => m)
        .record(data.block.transactions.len() as f64);
    ::metrics::histogram!("debug_trace.response_size_bytes", "method" => m)
        .record(json.byte_len() as f64);
    if dt.as_millis() >= SLOW_STAGE_THRESHOLD_MS {
        warn!(
            method = m,
            block_number = data.block.header.number,
            trace_ms = dt.as_millis() as u64,
            "block trace slow stages"
        );
    }
    Ok(json)
}
fn check_cache(
    cache: &Option<ResponseCache>,
    res: CachedResource,
    hash: B256,
    var: Option<ResponseVariant>,
    m: &'static str,
    start: Instant,
) -> Option<RawJson> {
    let hit = cache.as_ref()?.get(res, hash, var?)?;
    metrics::record_rpc_request(m, start.elapsed().as_secs_f64());
    ::metrics::counter!("debug_trace.block_data_fetches_total", "source" => "cache").increment(1);
    ::metrics::counter!("debug_trace.single_flight_total", "type" => "bypassed").increment(1);
    trace!(method = m, block_hash = %hash, cache_hit = true, "Cache hit");
    Some(hit)
}
fn serialize_reply<T: serde::Serialize>(
    res: &T,
    m: &'static str,
    max: usize,
) -> RpcResult<RawJson> {
    let json = RawJson::try_new_bounded(res, max).map_err(|e| match e {
        BoundedJsonError::Serde(err) => {
            metrics::record_rpc_error(m, ErrorReason::Internal);
            rpc_err(format!("Serialization failed: {err}"))
        }
        BoundedJsonError::Oversized { bytes, max } => {
            let msg = oversized_msg(m, bytes, max);
            metrics::record_rpc_error(m, ErrorReason::TraceFailed);
            rpc_err(msg)
        }
    })?;
    ::metrics::histogram!("debug_trace.response_size_bytes", "method" => m)
        .record(json.byte_len() as f64);
    Ok(json)
}
fn record_completion(m: &'static str, bn: u64, start: Instant) {
    let dt = start.elapsed();
    metrics::record_rpc_request(m, dt.as_secs_f64());
    if dt > SLOW_REQUEST_THRESHOLD {
        warn!(
            method = m,
            block_number = bn,
            elapsed_ms = dt.as_millis() as u64,
            "RPC request exceeded threshold"
        );
    }
}
fn cache_section(stats: Option<CacheStats>) -> serde_json::Value {
    match stats {
        Some(s) => serde_json::json!({
            "entryCount": s.entry_count, "totalBytes": s.total_bytes,
            "totalBytesMB": format!("{:.2}", s.total_bytes as f64 / 1_048_576.0),
            "hits": s.hits, "misses": s.misses, "hitRate": format!("{:.1}%", s.hit_rate())
        }),
        None => serde_json::json!({"status": "disabled"}),
    }
}
#[jsonrpsee::core::async_trait]
impl DebugTraceRpcServer for RpcContext {
    #[tracing::instrument(level = "trace", skip(self, opts), fields(block_number))]
    async fn trace_block_by_number(
        &self,
        bn: BlockNumberOrTag,
        opts: Option<GethDebugTracingOptions>,
    ) -> RpcResult<RawJson> {
        let (m, start, opts) =
            (METHOD_DEBUG_TRACE_BLOCK_BY_NUMBER, Instant::now(), opts.unwrap_or_default());
        let _g = self.watch_dog.start(m, WatchDogParam::Tag(bn));
        let (v, w) = classify_and_gate(m, &opts)?;
        self.serve_block_by_number(m, CachedResource::DebugTraceBlock, v, w, start, bn, |d| {
            self.trace_block_geth(d, opts)
        })
        .await
    }
    #[tracing::instrument(level = "trace", skip(self, opts))]
    async fn trace_block_by_hash(
        &self,
        h: B256,
        opts: Option<GethDebugTracingOptions>,
    ) -> RpcResult<RawJson> {
        let (m, start, opts) =
            (METHOD_DEBUG_TRACE_BLOCK_BY_HASH, Instant::now(), opts.unwrap_or_default());
        let _g = self.watch_dog.start(m, WatchDogParam::Hash(h));
        let (v, w) = classify_and_gate(m, &opts)?;
        let res = CachedResource::DebugTraceBlock;
        if let Some(hit) = check_cache(&self.response_cache, res, h, v, m, start) {
            return Ok(hit);
        }
        let dl = self.data_provider.fetch_deadline();
        let _p = self.acquire_execution(m, w, dl).await?;
        let d =
            self.data_provider.get_block_data_by_hash(h, dl).await.map_err(|e| dp_fail(m, &e))?;
        self.finish_block_trace(m, res, v, &d, start, |d| self.trace_block_geth(d, opts))
    }
    #[tracing::instrument(level = "trace", skip(self, opts))]
    async fn trace_transaction(
        &self,
        h: B256,
        opts: Option<GethDebugTracingOptions>,
    ) -> RpcResult<RawJson> {
        let (m, start, opts) =
            (METHOD_DEBUG_TRACE_TRANSACTION, Instant::now(), opts.unwrap_or_default());
        let _g = self.watch_dog.start(m, WatchDogParam::Hash(h));
        let (_, w) = classify_and_gate(m, &opts)?;
        let dl = self.data_provider.fetch_deadline();
        let _p = self.acquire_execution(m, w, dl).await?;
        let (d, idx) =
            self.data_provider.get_block_data_for_tx(h, dl).await.map_err(|e| dp_fail(m, &e))?;
        self.finish_tx_trace(m, &d, start, || {
            crate::tracing_executor::trace_transaction(
                &self.chain_spec,
                &d.block,
                idx,
                &d.witness,
                &d.contracts,
                opts,
            )
        })
    }
    async fn get_cache_status(&self) -> RpcResult<serde_json::Value> {
        let (m, start) = (metrics::METHOD_DEBUG_GET_CACHE_STATUS, Instant::now());
        metrics::record_request_shape(m, "default");
        let st = serde_json::json!({
            "responseCache": cache_section(self.response_cache.as_ref().map(ResponseCache::stats)),
            "blockDataCache": cache_section(self.data_provider.block_data_cache_stats()),
        });
        metrics::record_rpc_request(m, start.elapsed().as_secs_f64());
        Ok(st)
    }
}
#[jsonrpsee::core::async_trait]
impl TraceRpcServer for RpcContext {
    #[tracing::instrument(level = "trace", skip(self), fields(block_number))]
    async fn trace_block(&self, block_number: BlockNumberOrTag) -> RpcResult<RawJson> {
        let (m, start) = (METHOD_TRACE_BLOCK, Instant::now());
        let _g = self.watch_dog.start(m, WatchDogParam::Tag(block_number));
        metrics::record_request_shape(m, "default");
        self.serve_block_by_number(
            m,
            CachedResource::TraceBlock,
            Some(ResponseVariant::Default),
            TraceWeight::Normal,
            start,
            block_number,
            |d| {
                crate::tracing_executor::parity_trace_block_json(
                    &self.chain_spec,
                    &d.block,
                    &d.witness,
                    &d.contracts,
                    self.max_response_size,
                )
            },
        )
        .await
    }
    #[tracing::instrument(level = "trace", skip(self))]
    async fn trace_parity_transaction(&self, tx_hash: B256) -> RpcResult<RawJson> {
        let (m, start) = (METHOD_TRACE_TRANSACTION, Instant::now());
        let _g = self.watch_dog.start(m, WatchDogParam::Hash(tx_hash));
        metrics::record_request_shape(m, "default");
        let dl = self.data_provider.fetch_deadline();
        let _p = self.acquire_execution(m, TraceWeight::Normal, dl).await?;
        let (d, idx) = match self.data_provider.get_block_data_for_tx(tx_hash, dl).await {
            Ok(r) => r,
            Err(
                e @ (DataProviderError::TransactionNotFound(_) |
                DataProviderError::TransactionPending(_) |
                DataProviderError::Timeout { .. }),
            ) => {
                ::metrics::counter!("debug_trace_null_results_total", "method" => m, "reason" => classify_dp_err(&e).0.as_str()).increment(1);
                metrics::record_rpc_request(m, start.elapsed().as_secs_f64());
                return Ok(RawJson::null());
            }
            Err(e) => return Err(dp_fail(m, &e)),
        };
        self.finish_tx_trace(m, &d, start, || {
            crate::tracing_executor::parity_trace_transaction(
                &self.chain_spec,
                &d.block,
                idx,
                &d.witness,
                &d.contracts,
            )
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        block_data_cache::BlockDataCache,
        data_provider::{
            DEFAULT_WITNESS_TIMEOUT_SECS, WitnessFetchConfig,
            test_support::{fixture_block_data, hanging_url, noop_contract_cache},
        },
    };
    fn test_ctx(
        bd: Option<Arc<BlockDataCache>>,
        rc: Option<ResponseCache>,
        spec: ChainSpec,
    ) -> RpcContext {
        let u = hanging_url();
        let cfg = stateless_common::RpcClientConfig::trace_server();
        let rpc = Arc::new(
            stateless_common::RpcClient::new_with_config(&[&u], &[&u], cfg, None).unwrap(),
        );
        let wc = WitnessFetchConfig::with_defaults(DEFAULT_WITNESS_TIMEOUT_SECS);
        let dp = Arc::new(DataProvider::new(
            rpc,
            None,
            bd,
            noop_contract_cache(),
            wc,
            Duration::from_secs(1),
            1024,
        ));
        RpcContext::new(dp, Arc::new(spec), rc, None, usize::MAX)
    }
    #[test]
    fn error_mapping_sizing_and_classification() {
        let mut ls: Vec<_> = ErrorReason::ALL.iter().map(|r| r.as_str()).collect();
        ls.sort_unstable();
        ls.dedup();
        assert_eq!(ls.len(), ErrorReason::ALL.len());
        let (tx, s8, s13) =
            (B256::from([0x11; 32]), Duration::from_secs(8), Duration::from_secs(13));
        use DataProviderError as D;
        use ErrorReason as R;
        for (v, r, code) in [
            (D::TransactionNotFound(tx), R::NotFound, -32001),
            (D::TransactionPending(tx), R::NotFound, -32001),
            (D::Timeout { stage: TimeoutStage::Witness, elapsed: s8 }, R::DeadlineWitness, -32001),
            (D::Timeout { stage: TimeoutStage::Block, elapsed: s13 }, R::DeadlineBlock, -32001),
            (D::UnsupportedBlockTag(BlockNumberOrTag::Pending), R::InvalidParams, -32602),
            (eyre::eyre!("boom").into(), R::Internal, -32000),
        ] {
            let (reason, err) = classify_dp_err(&v);
            assert_eq!((err.code(), reason), (code, r));
        }
        let body = serde_json::json!({ "trace": "x".repeat(4096) });
        let sz = RawJson::try_new(&body).unwrap().byte_len();
        assert_eq!(
            serialize_reply(&body, METHOD_DEBUG_TRACE_TRANSACTION, sz).unwrap().byte_len(),
            sz
        );
        assert!(
            serialize_reply(&body, METHOD_DEBUG_TRACE_TRANSACTION, sz - 1)
                .unwrap_err()
                .message()
                .contains("exceeds")
        );
        let ov = compute_block_trace_json(&fixture_block_data(), METHOD_TRACE_BLOCK, 16, || {
            Err(TraceError::Oversized { bytes: 100, max: 16 })
        });
        assert!(matches!(ov, Err(TraceError::Request(_))));
        for raw in [
            serde_json::json!({"tracer": "callTracer", "tracerConfig": {"onlyTopCall": "yes"}}),
            serde_json::json!({"tracer": "erc7562Tracer"}),
        ] {
            let err = classify_and_gate("m", &serde_json::from_value(raw).unwrap()).unwrap_err();
            assert_eq!(err.code(), jsonrpsee::types::error::INVALID_PARAMS_CODE);
        }
        let m = test_ctx(None, None, ChainSpec::default()).into_rpc_module().unwrap();
        assert!(
            !m.method_names().any(|n| n.starts_with("admin_")) &&
                metrics::TIMED_METHOD_ALIASES
                    .iter()
                    .all(|&(a, _)| m.method_names().any(|n| n == a))
        );
    }
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn admission_cache_hit_eviction_and_raw_json_passthrough() {
        let mut m = jsonrpsee::server::RpcModule::new(());
        m.register_method("echo", |_, _, _| {
            jsonrpsee::ResponsePayload::success(
                RawJson::try_new(&serde_json::json!({"a": [1, 2], "b": "x"})).unwrap(),
            )
        })
        .unwrap();
        let (resp, _) =
            m.raw_json_request(r#"{"jsonrpc":"2.0","id":1,"method":"echo"}"#, 1).await.unwrap();
        assert!(resp.get().contains(r#""result":{"a":[1,2],"b":"x"}"#));
        let (hash, body) = (
            B256::from([9u8; 32]),
            RawJson::try_new(&serde_json::json!({"cached": true})).unwrap(),
        );
        let cache = ResponseCache::new(1_000_000, 100);
        cache.insert(CachedResource::DebugTraceBlock, hash, ResponseVariant::Default, &body);
        let lim = AdmissionLimiter::new(1, 8, 1);
        let _held = lim
            .acquire_execution(
                METHOD_DEBUG_TRACE_BLOCK_BY_HASH,
                TraceWeight::Normal,
                crate::rpc::middleware::test_support::far(),
            )
            .await
            .unwrap();
        let mut ctx = test_ctx(None, Some(cache), ChainSpec::default());
        ctx.admission = Some(Arc::clone(&lim));
        assert!(ctx.trace_block_by_hash(hash, None).await.unwrap().shares_bytes_with(&body));
        assert_eq!(
            ctx.trace_block_by_hash(B256::from([3u8; 32]), None).await.unwrap_err().code(),
            crate::rpc::admission::QUEUE_FULL_CODE
        );
        let spec = ChainSpec::from_genesis(
            stateless_test_utils::fixtures::TestFixtures::synthetic_shared()
                .load_genesis()
                .unwrap(),
        );
        let (bdc, bd) = (Arc::new(BlockDataCache::new(64 * 1024 * 1024)), fixture_block_data());
        let bh = bd.block.header.hash;
        bdc.insert(bh, Arc::new(bd));
        let ctx_req = test_ctx(Some(Arc::clone(&bdc)), None, spec);
        let bad_mux: GethDebugTracingOptions = serde_json::from_value(
            serde_json::json!({"tracer": "muxTracer", "tracerConfig": {"bogus": {}}}),
        )
        .unwrap();
        assert!(
            ctx_req.trace_block_by_hash(bh, Some(bad_mux)).await.is_err() &&
                bdc.stats().entry_count == 1
        );
        let mut bad = fixture_block_data();
        bad.witness = crate::server_db::test_support::empty_light_witness().into();
        bdc.insert(bh, Arc::new(bad));
        assert!(
            ctx_req.trace_block_by_hash(bh, None).await.is_err() && bdc.stats().entry_count == 0
        );
        assert_eq!(
            ctx_req.get_cache_status().await.unwrap()["responseCache"]["status"],
            "disabled"
        );
    }
}
