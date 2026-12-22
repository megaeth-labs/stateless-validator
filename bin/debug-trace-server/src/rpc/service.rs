//! RPC Service Module
//!
//! Contains all RPC method definitions and request handling logic using jsonrpsee proc-macros.
//! Separates RPC concerns from the main server initialization.

use std::{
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
use jsonrpsee::{core::RpcResult, proc_macros::rpc};
use stateless_core::ChainConfig;
use tracing::{trace, warn};

use super::{
    admission::{AdmissionError, AdmissionLimiter, ExecutionPermit},
    single_flight::{TraceFlightKey, TraceSingleFlight},
};
use crate::{
    data_provider::{
        BlockData, DataProvider, DataProviderError, SLOW_STAGE_THRESHOLD_MS, TimeoutStage,
        verify_tx_index,
    },
    metrics::{
        self, BlockDataEvictionMetrics, CacheStats, DataSourceMetrics, ErrorReason,
        EvmExecutionMetrics, METHOD_DEBUG_TRACE_BLOCK_BY_HASH, METHOD_DEBUG_TRACE_BLOCK_BY_NUMBER,
        METHOD_DEBUG_TRACE_TRANSACTION, METHOD_TRACE_BLOCK, METHOD_TRACE_TRANSACTION,
        ResponseSizeMetrics, RpcGlobalMetrics, SingleFlightMetrics,
    },
    raw_json::{BoundedJsonArrayWriter, RawJson, RawJsonError},
    response_cache::{CachedResource, RequestShape, ResponseCache, ResponseVariant, TraceWeight},
    tracing_executor::{
        TraceAbort, TraceError, TraceExecutionContext, TracePool, parity_trace_block_with_sink,
        parity_trace_transaction, parse_trace_timeout, safe_deadline, trace_block_with_sink,
        trace_transaction,
    },
};

/// Slow request threshold for logging warnings.
const SLOW_REQUEST_THRESHOLD: Duration = Duration::from_secs(5);

// RPC Trait Definitions (proc-macro)
/// Geth-style debug tracing RPC methods.
#[rpc(server, namespace = "debug")]
pub trait DebugTraceRpc {
    /// Trace block execution by block number.
    #[method(name = "traceBlockByNumber")]
    async fn trace_block_by_number(
        &self,
        block_number: BlockNumberOrTag,
        opts: Option<GethDebugTracingOptions>,
    ) -> RpcResult<RawJson>;

    /// Trace block execution by block hash.
    #[method(name = "traceBlockByHash")]
    async fn trace_block_by_hash(
        &self,
        block_hash: B256,
        opts: Option<GethDebugTracingOptions>,
    ) -> RpcResult<RawJson>;

    /// Trace a single transaction execution.
    #[method(name = "traceTransaction")]
    async fn trace_transaction(
        &self,
        tx_hash: B256,
        opts: Option<GethDebugTracingOptions>,
    ) -> RpcResult<RawJson>;

    /// Query current response cache status.
    #[method(name = "getCacheStatus")]
    async fn get_cache_status(&self) -> RpcResult<serde_json::Value>;
}

/// Parity/OpenEthereum-style trace RPC methods.
#[rpc(server, namespace = "trace")]
pub trait TraceRpc {
    /// Parity-style block tracing (flat call traces).
    #[method(name = "block")]
    async fn trace_block(&self, block_number: BlockNumberOrTag) -> RpcResult<RawJson>;

    /// Parity-style transaction tracing.
    /// Returns null (not error) when transaction is not found, matching mega-reth behavior.
    #[method(name = "transaction")]
    async fn trace_parity_transaction(&self, tx_hash: B256) -> RpcResult<RawJson>;
}

// RPC Watch Dog
/// Tracks in-flight RPC requests and logs warnings for long-running ones.
#[derive(Clone)]
pub struct RpcWatchDog {
    /// Active requests: request_id -> (method, params_summary, start_time)
    active_requests: Arc<DashMap<u64, (&'static str, String, Instant)>>,
    /// Monotonically increasing request ID counter.
    next_id: Arc<AtomicU64>,
    /// Prometheus metrics for inflight request tracking.
    global_metrics: RpcGlobalMetrics,
}

impl RpcWatchDog {
    /// Creates a new watch dog instance.
    pub fn new() -> Self {
        Self {
            active_requests: Arc::new(DashMap::new()),
            next_id: Arc::new(AtomicU64::new(0)),
            global_metrics: RpcGlobalMetrics::create(),
        }
    }

    /// Registers a new in-flight request. Returns a guard that automatically
    /// deregisters the request when dropped.
    fn start_request(&self, method: &'static str, params: String) -> WatchDogGuard {
        let id = self.next_id.fetch_add(1, Ordering::Relaxed);
        self.active_requests.insert(id, (method, params, Instant::now()));
        self.global_metrics.inc_inflight();
        WatchDogGuard {
            active_requests: Arc::clone(&self.active_requests),
            global_metrics: self.global_metrics.clone(),
            id,
        }
    }

    /// Background task that periodically checks for long-running requests.
    /// Logs a warning for any request exceeding the given threshold.
    pub async fn run_checker(&self, interval: Duration, warn_threshold: Duration) {
        loop {
            tokio::time::sleep(interval).await;
            let now = Instant::now();
            for entry in self.active_requests.iter() {
                let (method, params, start) = entry.value();
                let elapsed = now.duration_since(*start);
                if elapsed > warn_threshold {
                    warn!(
                        method = %method,
                        params = %params,
                        elapsed_secs = elapsed.as_secs(),
                        threshold_secs = warn_threshold.as_secs(),
                        "Long-running RPC request detected"
                    );
                }
            }
        }
    }
}

/// RAII guard that deregisters an in-flight request when dropped.
struct WatchDogGuard {
    active_requests: Arc<DashMap<u64, (&'static str, String, Instant)>>,
    global_metrics: RpcGlobalMetrics,
    id: u64,
}

impl Drop for WatchDogGuard {
    fn drop(&mut self) {
        self.active_requests.remove(&self.id);
        self.global_metrics.dec_inflight();
    }
}

// RPC Context
/// Shared context for all RPC handlers.
#[derive(Clone)]
pub struct RpcContext {
    /// Data provider for fetching block data (DB -> RPC with single-flight).
    data_provider: Arc<DataProvider>,
    /// Chain configuration containing hardfork activation rules.
    chain_config: Arc<ChainConfig>,
    /// Response cache for HTTP layer caching (None = disabled).
    response_cache: Option<ResponseCache>,
    /// Watch dog for tracking in-flight requests.
    watch_dog: RpcWatchDog,
    /// Inbound admission gate (`None` = disabled, every request executes immediately).
    admission: Option<Arc<AdmissionLimiter>>,
    /// Dedicated blocking worker pool for bounded EVM trace execution.
    trace_pool: TracePool,
    /// Cancellation-safe single-flight map for cacheable block and transaction traces.
    trace_single_flight: TraceSingleFlight,
    /// Cap on a single serialized reply body (`--max-response-size`).
    max_response_size: usize,
}

impl RpcContext {
    /// Creates a new RPC context.
    pub fn new(
        data_provider: Arc<DataProvider>,
        chain_config: Arc<ChainConfig>,
        response_cache: Option<ResponseCache>,
        admission: Option<Arc<AdmissionLimiter>>,
        trace_pool: TracePool,
        max_response_size: usize,
    ) -> Self {
        Self {
            data_provider,
            chain_config,
            response_cache,
            watch_dog: RpcWatchDog::new(),
            admission,
            trace_pool,
            trace_single_flight: TraceSingleFlight::default(),
            max_response_size,
        }
    }

    /// Returns a reference to the watch dog for spawning the checker task.
    pub fn watch_dog(&self) -> &RpcWatchDog {
        &self.watch_dog
    }

    /// Maps a [`TraceError`] to its JSON-RPC error, recording per-method error metrics and
    /// evicting cached block data only for data-attributable failures ([`TraceError::Data`] or
    /// [`TraceError::Panic`]); request errors and bounded aborts never evict healthy block data.
    fn trace_failure_to_rpc_err(
        &self,
        method: &'static str,
        block_hash: &B256,
        error: &TraceError,
    ) -> jsonrpsee::types::ErrorObjectOwned {
        let (reason, evict_block_data) = match error {
            TraceError::Data(_) => (ErrorReason::TraceFailed, true),
            TraceError::Request(_) => (ErrorReason::TraceFailed, false),
            TraceError::Panic(_) => (ErrorReason::Internal, true),
            TraceError::Aborted(abort) => {
                let reason = match abort {
                    TraceAbort::Timeout { .. } => ErrorReason::TraceTimeout,
                    TraceAbort::StructLogBudget { .. } => {
                        metrics::record_response_oversized(method);
                        ErrorReason::TraceLimitExceeded
                    }
                    TraceAbort::CallFrameLimit { .. } | TraceAbort::LogLimit { .. } => {
                        ErrorReason::TraceLimitExceeded
                    }
                    TraceAbort::Cancelled => ErrorReason::TraceFailed,
                };
                (reason, false)
            }
        };
        metrics::record_rpc_error(method, reason);
        if evict_block_data && self.data_provider.evict_block_data(block_hash) {
            BlockDataEvictionMetrics::new_for_method(method).record();
        }
        rpc_err(format!("Trace execution failed: {error}"))
    }

    /// Creates the merged RPC module containing all methods.
    ///
    /// Also registers `timed_` prefixed aliases for every method, so that
    /// e.g. `timed_debug_traceBlockByNumber` routes to the same handler as
    /// `debug_traceBlockByNumber`.
    pub fn into_rpc_module(self) -> eyre::Result<jsonrpsee::server::RpcModule<()>> {
        let mut module = jsonrpsee::server::RpcModule::new(());
        module.merge(DebugTraceRpcServer::into_rpc(self.clone()))?;
        module.merge(TraceRpcServer::into_rpc(self))?;

        // Register timed_ aliases for all methods
        for &(alias, existing) in metrics::TIMED_METHOD_ALIASES {
            module.register_alias(alias, existing)?;
        }

        Ok(module)
    }

    /// The shared by-number prelude, encoding the reorg-safety invariant once for both
    /// by-number handlers: resolve tag -> number -> canonical hash (local index first)
    /// *before* the cache lookup, all on one request deadline; on a miss, fetch block data
    /// by the resolved hash + number on the remaining budget (a tag resolution already
    /// bound number -> hash in its one upstream response, so it skips the canonical-hash
    /// step). Slow prelude stages are warned about here, where they are measured;
    /// trace/serialize timing lives in [`compute_block_trace`] and cache-insert timing in
    /// [`insert_cache`].
    async fn lookup_block_by_number(
        &self,
        method: &'static str,
        resource: CachedResource,
        variant: Option<ResponseVariant>,
        weight: TraceWeight,
        block_number: BlockNumberOrTag,
        start: Instant,
    ) -> Result<BlockLookup, jsonrpsee::types::ErrorObjectOwned> {
        let deadline = self.data_provider.fetch_deadline();

        let t0 = Instant::now();
        let (block_num, tag_hash) = self
            .data_provider
            .resolve_block_number(block_number, deadline)
            .await
            .map_err(|e| data_provider_failure(method, &e))?;
        let resolve_ms = t0.elapsed().as_millis();
        tracing::Span::current().record("block_number", block_num);

        let t1 = Instant::now();
        let block_hash = match tag_hash {
            Some(hash) => hash,
            None => self
                .data_provider
                .resolve_canonical_hash(block_num, deadline)
                .await
                .map_err(|e| data_provider_failure(method, &e))?,
        };
        let resolve_hash_ms = t1.elapsed().as_millis();

        if let Some(cached) =
            check_cache(&self.response_cache, resource, block_hash, variant, method, start)
        {
            return Ok(BlockLookup::Cached(cached));
        }

        // Past the cache: this request is going to fetch and replay a block, so it needs an
        // execution permit. Acquired *here* rather than at the gate so a cache hit — which
        // costs microseconds — is never queued behind cold traces, and so the wait sits
        // inside the deadline minted above instead of on top of it.
        let permit = self.acquire_execution(method, weight, deadline).await?;

        let t2 = Instant::now();
        let data = self
            .data_provider
            .get_block_data(block_hash, Some(block_num), deadline)
            .await
            .map_err(|e| data_provider_failure(method, &e))?;
        let fetch_ms = t2.elapsed().as_millis();

        if resolve_ms >= SLOW_STAGE_THRESHOLD_MS ||
            resolve_hash_ms >= SLOW_STAGE_THRESHOLD_MS ||
            fetch_ms >= SLOW_STAGE_THRESHOLD_MS
        {
            warn!(
                method,
                block_number = block_num,
                resolve_ms = resolve_ms as u64,
                resolve_hash_ms = resolve_hash_ms as u64,
                fetch_data_ms = fetch_ms as u64,
                "by-number lookup slow stages detected"
            );
        }

        Ok(BlockLookup::Fetched(data, permit))
    }

    /// Waits for an execution permit, or refuses when the wait would outlast the budget.
    ///
    /// `deadline` must be the same one the request's fetch will run under, so the wait is
    /// carved out of that budget rather than added on top of it.
    ///
    /// `Ok(None)` means admission control is disabled for this process.
    async fn acquire_execution(
        &self,
        method: &'static str,
        weight: TraceWeight,
        deadline: Instant,
    ) -> Result<Option<ExecutionPermit>, jsonrpsee::types::ErrorObjectOwned> {
        let Some(limiter) = &self.admission else { return Ok(None) };
        let cutoff = self.data_provider.permit_cutoff(deadline);
        match limiter.acquire_execution(method, weight, cutoff).await {
            Ok(permit) => Ok(Some(permit)),
            Err(AdmissionError::Overloaded) => Err(overloaded_err(method)),
        }
    }

    /// Dispatches a blocking trace job on [`TracePool`], coalescing cacheable shapes through
    /// [`TraceSingleFlight`] (which cancels only when the final waiter drops, populates
    /// `ResponseCache` once on success, and enforces each caller's own `requested_timeout`
    /// independently of other waiters).
    async fn dispatch_trace_job(
        &self,
        method: &'static str,
        block_hash: B256,
        flight_key: Option<TraceFlightKey>,
        permit: Option<ExecutionPermit>,
        requested_timeout: Option<Duration>,
        job: impl FnOnce(TraceExecutionContext) -> Result<RawJson, TraceError> + Send + 'static,
    ) -> RpcResult<RawJson> {
        let Some(key) = flight_key else {
            return self
                .trace_pool
                .run(permit, requested_timeout, job)
                .await
                .map_err(|e| self.trace_failure_to_rpc_err(method, &block_hash, &e));
        };

        let timeout = self.trace_pool.effective_timeout(requested_timeout);
        let waiter_deadline = safe_deadline(Instant::now(), timeout);
        let pool = self.trace_pool.clone();
        let cache = self.response_cache.clone();
        let flight = self.trace_single_flight.execute(key, move |cancel| async move {
            if let Some(cached) =
                cache.as_ref().and_then(|c| c.recheck(key.resource, key.block_hash, key.variant))
            {
                return (Ok(cached), 0);
            }
            let (res, cpu_ns) = pool.run_cancellable(cancel, permit, None, job).await;
            if let Ok(json) = &res {
                insert_cache(&cache, key.resource, key.block_hash, Some(key.variant), method, json);
            }
            (res.map_err(Arc::new), cpu_ns)
        });
        let Ok((outcome, cpu_ns)) = tokio::time::timeout_at(waiter_deadline.into(), flight).await
        else {
            metrics::record_rpc_error(method, ErrorReason::TraceTimeout);
            return Err(rpc_err(format!(
                "Trace execution failed: {}",
                TraceAbort::Timeout { timeout }
            )));
        };
        crate::middleware::timing::record_off_thread_cpu(cpu_ns);
        outcome.map_err(|e| self.trace_failure_to_rpc_err(method, &key.block_hash, &e))
    }

    /// Runs a block-level trace on [`TracePool`], streaming each element into
    /// [`BoundedJsonArrayWriter`] and coalescing cacheable shapes via [`TraceSingleFlight`].
    #[allow(clippy::too_many_arguments)]
    async fn run_streaming_block_trace<T: serde::Serialize>(
        &self,
        method: &'static str,
        resource: CachedResource,
        variant: Option<ResponseVariant>,
        data: Arc<BlockData>,
        permit: Option<ExecutionPermit>,
        requested_timeout: Option<Duration>,
        trace: impl FnOnce(
            &ChainConfig,
            &BlockData,
            TraceExecutionContext,
            &mut dyn FnMut(T) -> Result<(), TraceError>,
        ) -> Result<(), TraceError>
        + Send
        + 'static,
    ) -> RpcResult<RawJson> {
        let (block_hash, chain_config, max_size) =
            (data.block.header.hash, Arc::clone(&self.chain_config), self.max_response_size);
        let key = variant.map(|v| TraceFlightKey::new(resource, block_hash, v));
        self.dispatch_trace_job(method, block_hash, key, permit, requested_timeout, move |ctx| {
            compute_streaming_block_trace(&data, method, max_size, ctx, |ctx, emit| {
                trace(&chain_config, &data, ctx, emit)
            })
        })
        .await
    }

    /// Runs a single-transaction trace on [`TracePool`], coalescing when `flight_key` is `Some`.
    async fn run_tx_trace<T: serde::Serialize>(
        &self,
        method: &'static str,
        data: Arc<BlockData>,
        flight_key: Option<TraceFlightKey>,
        permit: Option<ExecutionPermit>,
        requested_timeout: Option<Duration>,
        trace: impl FnOnce(&ChainConfig, &BlockData, TraceExecutionContext) -> Result<T, TraceError>
        + Send
        + 'static,
    ) -> RpcResult<RawJson> {
        let (block_hash, chain_config, max_size) =
            (data.block.header.hash, Arc::clone(&self.chain_config), self.max_response_size);
        self.dispatch_trace_job(
            method,
            block_hash,
            flight_key,
            permit,
            requested_timeout,
            move |ctx| {
                compute_tx_trace(method, max_size, ctx, |ctx| trace(&chain_config, &data, ctx))
            },
        )
        .await
    }
}

/// Outcome of [`RpcContext::lookup_block_by_number`].
enum BlockLookup {
    /// Served straight from the response cache.
    Cached(RawJson),
    /// Cache miss: block data fetched by the resolved canonical hash, ready to trace.
    Fetched(Arc<BlockData>, Option<ExecutionPermit>),
}

// Error Helpers
/// Error code for internal errors.
const ERROR_CODE_INTERNAL: i32 = -32000;
/// Error code for "resource not found" (used for missing blocks / pending txs / deadline).
const ERROR_CODE_NOT_FOUND: i32 = -32001;

/// Creates a JSON-RPC internal error (code -32000).
/// Used for execution failures, serialization errors, etc.
fn rpc_err(msg: String) -> jsonrpsee::types::ErrorObjectOwned {
    jsonrpsee::types::ErrorObjectOwned::owned(ERROR_CODE_INTERNAL, msg, None::<()>)
}

/// Creates a JSON-RPC invalid-params error (code -32602).
pub(crate) fn invalid_params_err(msg: impl Into<String>) -> jsonrpsee::types::ErrorObjectOwned {
    jsonrpsee::types::ErrorObjectOwned::owned(
        jsonrpsee::types::error::INVALID_PARAMS_CODE,
        msg.into(),
        None::<()>,
    )
}

/// Classifies `opts`, records the request-shape metric, validates any per-request `timeout`,
/// and rejects invalid `tracerConfig` or unsupported tracers with `-32602` before fetching.
fn classify_and_gate(
    method_name: &'static str,
    opts: &GethDebugTracingOptions,
) -> Result<
    (Option<ResponseVariant>, TraceWeight, Option<Duration>),
    jsonrpsee::types::ErrorObjectOwned,
> {
    let shape = RequestShape::classify(opts);
    metrics::record_request_shape(method_name, shape.label());
    // Exhaustive on purpose, like `classify` itself: a future shape variant must make
    // an explicit gate decision here instead of silently passing through.
    let message = match &shape {
        RequestShape::Cacheable(_) | RequestShape::Bypass(_) => {
            match opts.timeout.as_deref().map(parse_trace_timeout).transpose() {
                Ok(timeout) => return Ok((shape.cache_variant(), shape.weight(), timeout)),
                Err(err) => err,
            }
        }
        RequestShape::InvalidTracerConfig { label, error } => {
            format!("invalid tracerConfig for {label}: {error}")
        }
        RequestShape::Unsupported { label } => format!("unsupported tracer: {label}"),
    };
    metrics::record_rpc_error(method_name, ErrorReason::InvalidParams);
    Err(invalid_params_err(message))
}

/// Renders an admission refusal raised *after* the handler recorded its arrival.
///
/// Only the outcome side is recorded here: the arrival is the handler's own shape, already
/// counted at entry, so the identity closes with `reason="overloaded"` alone. The
/// middleware's own shed — the one that happens before any handler runs — records both
/// sides itself through `metrics::record_admission_shed`.
fn overloaded_err(method: &'static str) -> jsonrpsee::types::ErrorObjectOwned {
    metrics::record_rpc_error(method, ErrorReason::Overloaded);
    super::admission::queue_full_error()
}

/// Maps a [`DataProviderError`] to a JSON-RPC error object.
///
/// Classification strategy: anything that could plausibly be a client mistake ("block doesn't
/// exist upstream", "tx pending", "upstream too slow") surfaces as `-32001 resource not found`.
/// Genuine internal failures (transport decode, DB corruption) fall through to `-32000`.
fn data_provider_error_to_rpc_error(e: &DataProviderError) -> jsonrpsee::types::ErrorObjectOwned {
    use jsonrpsee::types::ErrorObjectOwned;
    match e {
        DataProviderError::TransactionNotFound(_) |
        DataProviderError::TransactionPending(_) |
        DataProviderError::Timeout { .. } => {
            ErrorObjectOwned::owned(ERROR_CODE_NOT_FOUND, e.to_string(), None::<()>)
        }
        DataProviderError::UnsupportedBlockTag(_) => invalid_params_err(e.to_string()),
        DataProviderError::Internal(_) => {
            ErrorObjectOwned::owned(ERROR_CODE_INTERNAL, "internal error".to_string(), None::<()>)
        }
    }
}

/// The `reason` label for a [`DataProviderError`] — deliberately finer than the JSON-RPC
/// code, which folds three of these into `-32001` (see [`ErrorReason`]).
fn error_reason(e: &DataProviderError) -> ErrorReason {
    match e {
        DataProviderError::Timeout { stage: TimeoutStage::Witness, .. } => {
            ErrorReason::DeadlineWitness
        }
        DataProviderError::Timeout { stage: TimeoutStage::Block, .. } => ErrorReason::DeadlineBlock,
        DataProviderError::TransactionNotFound(_) | DataProviderError::TransactionPending(_) => {
            ErrorReason::NotFound
        }
        DataProviderError::UnsupportedBlockTag(_) => ErrorReason::InvalidParams,
        DataProviderError::Internal(_) => ErrorReason::Internal,
    }
}

/// Records a [`DataProviderError`] against `method` and renders it as an RPC error.
///
/// Single funnel for every fetch-path failure so the counter and the returned code are
/// emitted from one place and cannot drift apart as new call sites appear.
fn data_provider_failure(
    method: &str,
    e: &DataProviderError,
) -> jsonrpsee::types::ErrorObjectOwned {
    metrics::record_rpc_error(method, error_reason(e));
    data_provider_error_to_rpc_error(e)
}

// Trace Computation Helpers
/// Runs a single-transaction trace closure on a blocking worker, recording EVM metrics and
/// serializing straight into [`RawJson`] under `--max-response-size` and `exec_ctx`.
fn compute_tx_trace<T: serde::Serialize>(
    method_name: &'static str,
    max_response_size: usize,
    exec_ctx: TraceExecutionContext,
    run: impl FnOnce(TraceExecutionContext) -> Result<T, TraceError>,
) -> Result<RawJson, TraceError> {
    let start = Instant::now();
    let results = run(exec_ctx.clone())?;
    EvmExecutionMetrics::new_for_method(method_name).record(start.elapsed().as_secs_f64(), 1);
    exec_ctx.check_runtime()?;
    let json = RawJson::try_new_bounded_with_check(&results, max_response_size, || {
        exec_ctx.check_runtime()
    })
    .map_err(|err| map_raw_json_error(err, method_name))?;
    ResponseSizeMetrics::new_for_method(method_name).record(json.byte_len());
    Ok(json)
}

/// Streams a block-level trace directly into a [`BoundedJsonArrayWriter`], dropping each
/// transaction's trace struct immediately after serialization and aborting mid-block if
/// `--max-response-size`, the deadline, or cancellation trips.
fn compute_streaming_block_trace<T: serde::Serialize>(
    data: &BlockData,
    method_name: &'static str,
    max_response_size: usize,
    exec_ctx: TraceExecutionContext,
    run: impl FnOnce(
        TraceExecutionContext,
        &mut dyn FnMut(T) -> Result<(), TraceError>,
    ) -> Result<(), TraceError>,
) -> Result<RawJson, TraceError> {
    let start = Instant::now();
    let check_ctx = exec_ctx.clone();
    let mut writer =
        BoundedJsonArrayWriter::new(max_response_size, move || check_ctx.check_runtime())
            .map_err(|err| map_raw_json_error(err, method_name))?;
    let mut serialize_elapsed = Duration::ZERO;
    let mut hit_size_limit = false;

    let run_res = run(exec_ctx, &mut |elem| {
        let ser_start = Instant::now();
        let res = writer.push(&elem).map_err(|err| {
            hit_size_limit |= matches!(err, RawJsonError::TooLarge { .. });
            map_raw_json_error(err, method_name)
        });
        serialize_elapsed += ser_start.elapsed();
        res
    });

    let trace_elapsed = start.elapsed().saturating_sub(serialize_elapsed);
    let tx_count = data.block.transactions.len();
    if run_res.is_ok() || hit_size_limit {
        EvmExecutionMetrics::new_for_method(method_name)
            .record(trace_elapsed.as_secs_f64(), tx_count);
    }
    run_res?;

    let ser_start = Instant::now();
    let json = writer.finish().map_err(|err| map_raw_json_error(err, method_name))?;
    serialize_elapsed += ser_start.elapsed();

    let response_size = json.byte_len();
    ResponseSizeMetrics::new_for_method(method_name).record(response_size);

    let trace_ms = trace_elapsed.as_millis();
    let serialize_ms = serialize_elapsed.as_millis();
    if trace_ms >= SLOW_STAGE_THRESHOLD_MS || serialize_ms >= SLOW_STAGE_THRESHOLD_MS {
        warn!(
            method = method_name,
            block_number = data.block.header.number,
            tx_count,
            trace_ms = trace_ms as u64,
            serialize_ms = serialize_ms as u64,
            response_size_kb = response_size / 1024,
            "block trace slow stages detected"
        );
    }

    Ok(json)
}

fn map_raw_json_error(err: RawJsonError<TraceAbort>, method_name: &'static str) -> TraceError {
    match err {
        RawJsonError::TooLarge { limit } => {
            metrics::record_response_oversized(method_name);
            warn!(
                method = method_name,
                max_response_size = limit,
                "aborted response serialization at the configured size limit"
            );
            TraceError::Request(format!(
                "response exceeds the {limit}-byte limit; use a lighter tracer, or request fewer \
                 blocks per batch"
            ))
        }
        RawJsonError::Aborted(abort) => TraceError::Aborted(abort),
        RawJsonError::Serialize(e) => TraceError::Request(format!("Serialization failed: {e}")),
    }
}

// Cache Helper Functions
/// Checks the cache for `(resource, block_hash, variant)`; a hit records request metrics
/// and returns the pre-serialized response bytes, ready to splice into the reply. A
/// `None` variant marks a non-cacheable request shape and bypasses the lookup entirely
/// (no hit/miss accounting). By-number callers resolve the canonical hash *before*
/// calling this, so a hit is correct by construction — there is no serve-time
/// canonicality validation anymore.
fn check_cache(
    cache: &Option<ResponseCache>,
    resource: CachedResource,
    block_hash: B256,
    variant: Option<ResponseVariant>,
    method_name: &'static str,
    start: Instant,
) -> Option<RawJson> {
    let cached_value = cache.as_ref()?.get(resource, block_hash, variant?)?;

    let total_ms = start.elapsed().as_secs_f64() * 1000.0;
    metrics::record_rpc_request(method_name, total_ms / 1000.0);
    DataSourceMetrics::new_for_source("cache").record();
    SingleFlightMetrics::new_for_type("bypassed").record();

    trace!(
        method = method_name,
        block_hash = %block_hash,
        total_ms = format!("{:.2}", total_ms),
        cache_hit = true,
        "Cache hit - returning cached result"
    );

    Some(cached_value)
}

/// Inserts a computed response under the hash of the block it was computed for; a no-op
/// when the cache is disabled or the request shape is not cacheable (`variant` is `None`).
/// The insert shares the reply's already-serialized bytes (an `Arc` clone), but it is not
/// free: at the weight ceiling `quick_cache` evicts synchronously and each eviction takes
/// the index lock, so the insert is still timed and warned about here, where it happens.
fn insert_cache(
    cache: &Option<ResponseCache>,
    resource: CachedResource,
    block_hash: B256,
    variant: Option<ResponseVariant>,
    method_name: &'static str,
    result: &RawJson,
) {
    let (Some(cache), Some(variant)) = (cache, variant) else {
        return;
    };
    let t = Instant::now();
    cache.insert(resource, block_hash, variant, result);
    let insert_ms = t.elapsed().as_millis();
    if insert_ms >= SLOW_STAGE_THRESHOLD_MS {
        warn!(
            method = method_name,
            block_hash = %block_hash,
            cache_insert_ms = insert_ms as u64,
            "slow response-cache insert"
        );
    }
}

/// Records metrics and logs for a completed request.
fn record_request_completion(
    method_name: &'static str,
    block_num: u64,
    tx_hash: Option<B256>,
    start: Instant,
) {
    let elapsed = start.elapsed();
    metrics::record_rpc_request(method_name, elapsed.as_secs_f64());

    if elapsed > SLOW_REQUEST_THRESHOLD {
        warn!(
            method = method_name,
            tx_hash = ?tx_hash,
            block_number = block_num,
            elapsed_ms = elapsed.as_millis() as u64,
            threshold_ms = SLOW_REQUEST_THRESHOLD.as_millis() as u64,
            "RPC request exceeded threshold"
        );
    }
}

// DebugTraceRpc Implementation
#[jsonrpsee::core::async_trait]
impl DebugTraceRpcServer for RpcContext {
    #[tracing::instrument(level = "trace", skip(self, opts), fields(block_number))]
    async fn trace_block_by_number(
        &self,
        block_number: BlockNumberOrTag,
        opts: Option<GethDebugTracingOptions>,
    ) -> RpcResult<RawJson> {
        let _guard = self
            .watch_dog
            .start_request(METHOD_DEBUG_TRACE_BLOCK_BY_NUMBER, format!("{block_number}"));
        let start = Instant::now();
        let opts = opts.unwrap_or_default();
        let (variant, weight, requested_timeout) =
            classify_and_gate(METHOD_DEBUG_TRACE_BLOCK_BY_NUMBER, &opts)?;

        let (data, permit) = match self
            .lookup_block_by_number(
                METHOD_DEBUG_TRACE_BLOCK_BY_NUMBER,
                CachedResource::DebugTraceBlock,
                variant,
                weight,
                block_number,
                start,
            )
            .await?
        {
            BlockLookup::Cached(cached) => return Ok(cached),
            BlockLookup::Fetched(data, permit) => (data, permit),
        };

        let block_num = data.block.header.number;
        let result = self
            .run_streaming_block_trace(
                METHOD_DEBUG_TRACE_BLOCK_BY_NUMBER,
                CachedResource::DebugTraceBlock,
                variant,
                data,
                permit,
                requested_timeout,
                move |s, d, c, e| {
                    trace_block_with_sink(s, &d.block, &d.witness, &d.contracts, opts, c, e)
                },
            )
            .await?;

        record_request_completion(METHOD_DEBUG_TRACE_BLOCK_BY_NUMBER, block_num, None, start);
        Ok(result)
    }

    #[tracing::instrument(level = "trace", skip(self, opts))]
    async fn trace_block_by_hash(
        &self,
        block_hash: B256,
        opts: Option<GethDebugTracingOptions>,
    ) -> RpcResult<RawJson> {
        let _guard =
            self.watch_dog.start_request(METHOD_DEBUG_TRACE_BLOCK_BY_HASH, format!("{block_hash}"));
        let start = Instant::now();
        let opts = opts.unwrap_or_default();
        let (variant, weight, requested_timeout) =
            classify_and_gate(METHOD_DEBUG_TRACE_BLOCK_BY_HASH, &opts)?;

        // Check cache — the requested hash IS the key; no resolution step.
        if let Some(cached) = check_cache(
            &self.response_cache,
            CachedResource::DebugTraceBlock,
            block_hash,
            variant,
            METHOD_DEBUG_TRACE_BLOCK_BY_HASH,
            start,
        ) {
            return Ok(cached);
        }

        // Minted once and used for both the permit wait and the fetch, so the queue is carved
        // out of the request's budget rather than added on top of it; the permit moves into
        // the blocking trace task and stays held until worker exit.
        let deadline = self.data_provider.fetch_deadline();
        let permit =
            self.acquire_execution(METHOD_DEBUG_TRACE_BLOCK_BY_HASH, weight, deadline).await?;
        let data = self
            .data_provider
            .get_block_data_by_hash(block_hash, deadline)
            .await
            .map_err(|e| data_provider_failure(METHOD_DEBUG_TRACE_BLOCK_BY_HASH, &e))?;
        let block_num = data.block.header.number;
        let result = self
            .run_streaming_block_trace(
                METHOD_DEBUG_TRACE_BLOCK_BY_HASH,
                CachedResource::DebugTraceBlock,
                variant,
                data,
                permit,
                requested_timeout,
                move |s, d, c, e| {
                    trace_block_with_sink(s, &d.block, &d.witness, &d.contracts, opts, c, e)
                },
            )
            .await?;

        record_request_completion(METHOD_DEBUG_TRACE_BLOCK_BY_HASH, block_num, None, start);
        Ok(result)
    }

    #[tracing::instrument(level = "trace", skip(self, opts))]
    async fn trace_transaction(
        &self,
        tx_hash: B256,
        opts: Option<GethDebugTracingOptions>,
    ) -> RpcResult<RawJson> {
        let _guard =
            self.watch_dog.start_request(METHOD_DEBUG_TRACE_TRANSACTION, format!("{tx_hash}"));
        let start = Instant::now();
        let opts = opts.unwrap_or_default();
        let (variant, weight, requested_timeout) =
            classify_and_gate(METHOD_DEBUG_TRACE_TRANSACTION, &opts)?;

        // Resolve tx coordinates first so cacheable shapes can hit ResponseCache without
        // acquiring an execution permit or fetching block/witness data.
        let deadline = self.data_provider.fetch_deadline();
        let loc = self
            .data_provider
            .resolve_tx_location(tx_hash, deadline)
            .await
            .map_err(|e| data_provider_failure(METHOD_DEBUG_TRACE_TRANSACTION, &e))?;
        if let Some(cached) = check_cache(
            &self.response_cache,
            CachedResource::DebugTraceTransaction(tx_hash),
            loc.block_hash,
            variant,
            METHOD_DEBUG_TRACE_TRANSACTION,
            start,
        ) {
            return Ok(cached);
        }

        let permit =
            self.acquire_execution(METHOD_DEBUG_TRACE_TRANSACTION, weight, deadline).await?;
        let data = self
            .data_provider
            .get_block_data(loc.block_hash, loc.block_number, deadline)
            .await
            .map_err(|e| data_provider_failure(METHOD_DEBUG_TRACE_TRANSACTION, &e))?;
        let tx_index = verify_tx_index(&data.block, tx_hash, loc.tx_index)
            .map_err(|e| data_provider_failure(METHOD_DEBUG_TRACE_TRANSACTION, &e))?;

        let block_num = data.block.header.number;
        let flight_key = variant.map(|v| {
            TraceFlightKey::new(
                CachedResource::DebugTraceTransaction(tx_hash),
                data.block.header.hash,
                v,
            )
        });
        let json = self
            .run_tx_trace(
                METHOD_DEBUG_TRACE_TRANSACTION,
                data,
                flight_key,
                permit,
                requested_timeout,
                move |spec, data, ctx| {
                    trace_transaction(
                        spec,
                        &data.block,
                        tx_index,
                        tx_hash,
                        &data.witness,
                        &data.contracts,
                        opts,
                        ctx,
                    )
                },
            )
            .await?;

        record_request_completion(METHOD_DEBUG_TRACE_TRANSACTION, block_num, Some(tx_hash), start);
        Ok(json)
    }

    async fn get_cache_status(&self) -> RpcResult<serde_json::Value> {
        let start = Instant::now();
        // Arrival + served, so the one method outside the trace pipeline still balances
        // against the middleware's cancelled/rejected terms.
        metrics::record_request_shape(metrics::METHOD_DEBUG_GET_CACHE_STATUS, "default");
        let status = serde_json::json!({
            "responseCache": cache_section(self.response_cache.as_ref().map(ResponseCache::stats)),
            "blockDataCache": cache_section(self.data_provider.block_data_cache_stats()),
        });
        metrics::record_rpc_request(
            metrics::METHOD_DEBUG_GET_CACHE_STATUS,
            start.elapsed().as_secs_f64(),
        );
        Ok(status)
    }
}

/// Renders one cache's `debug_getCacheStatus` JSON section: its [`CacheStats`], or
/// `{"status": "disabled"}` when the cache is off.
fn cache_section(stats: Option<CacheStats>) -> serde_json::Value {
    match stats {
        Some(stats) => serde_json::json!({
            "entryCount": stats.entry_count,
            "totalBytes": stats.total_bytes,
            "totalBytesMB": format!("{:.2}", stats.total_bytes as f64 / 1024.0 / 1024.0),
            "hits": stats.hits,
            "misses": stats.misses,
            "hitRate": format!("{:.1}%", stats.hit_rate())
        }),
        None => serde_json::json!({"status": "disabled"}),
    }
}

// TraceRpc Implementation
#[jsonrpsee::core::async_trait]
impl TraceRpcServer for RpcContext {
    #[tracing::instrument(level = "trace", skip(self), fields(block_number))]
    async fn trace_block(&self, block_number: BlockNumberOrTag) -> RpcResult<RawJson> {
        let _guard = self.watch_dog.start_request(METHOD_TRACE_BLOCK, format!("{block_number}"));
        let start = Instant::now();
        // Opts-less, so every request is the default shape — recorded here because this
        // method never passes `classify_and_gate`, and the accounting identity needs an
        // arrival for it too.
        metrics::record_request_shape(METHOD_TRACE_BLOCK, "default");

        // `trace_block` takes no tracer options, so its variant is always `Default`.
        let (data, permit) = match self
            .lookup_block_by_number(
                METHOD_TRACE_BLOCK,
                CachedResource::TraceBlock,
                Some(ResponseVariant::Default),
                TraceWeight::Normal,
                block_number,
                start,
            )
            .await?
        {
            BlockLookup::Cached(cached) => return Ok(cached),
            BlockLookup::Fetched(data, permit) => (data, permit),
        };

        let block_num = data.block.header.number;
        let result = self
            .run_streaming_block_trace(
                METHOD_TRACE_BLOCK,
                CachedResource::TraceBlock,
                Some(ResponseVariant::Default),
                data,
                permit,
                None,
                |s, d, c, e| {
                    parity_trace_block_with_sink(s, &d.block, &d.witness, &d.contracts, c, e)
                },
            )
            .await?;

        record_request_completion(METHOD_TRACE_BLOCK, block_num, None, start);
        Ok(result)
    }

    #[tracing::instrument(level = "trace", skip(self))]
    async fn trace_parity_transaction(&self, tx_hash: B256) -> RpcResult<RawJson> {
        let _guard = self.watch_dog.start_request(METHOD_TRACE_TRANSACTION, format!("{tx_hash}"));
        let start = Instant::now();
        // Opts-less arrival, mirroring `trace_block` — without it every null/served
        // response here would count against a zero arrival side.
        metrics::record_request_shape(METHOD_TRACE_TRANSACTION, "default");

        // Refused capacity is surfaced as a real error, never degraded to the `null` below:
        // a client that reads `null` learns "no such transaction" and does not back off.
        // One deadline for the wait and the fetch; see `trace_block_by_hash`.
        let deadline = self.data_provider.fetch_deadline();
        let permit =
            self.acquire_execution(METHOD_TRACE_TRANSACTION, TraceWeight::Normal, deadline).await?;

        // Return null instead of error when tx not found or unreachable (matches mega-reth);
        // surface genuine Internal failures as -32000. Branches on the typed variant so any
        // future `DataProviderError` addition must be classified explicitly at compile time.
        let (data, tx_index) =
            match self.data_provider.get_block_data_for_tx(tx_hash, deadline).await {
                Ok(result) => result,
                Err(
                    e @ (DataProviderError::TransactionNotFound(_) |
                    DataProviderError::TransactionPending(_) |
                    DataProviderError::Timeout { .. }),
                ) => {
                    // A null result is still a served request — count it as one, and keep
                    // the degraded cause visible on its own counter.
                    metrics::record_null_result(METHOD_TRACE_TRANSACTION, error_reason(&e));
                    metrics::record_rpc_request(
                        METHOD_TRACE_TRANSACTION,
                        start.elapsed().as_secs_f64(),
                    );
                    return Ok(RawJson::null());
                }
                Err(
                    e
                    @ (DataProviderError::Internal(_) | DataProviderError::UnsupportedBlockTag(_)),
                ) => {
                    return Err(data_provider_failure(METHOD_TRACE_TRANSACTION, &e));
                }
            };

        let block_num = data.block.header.number;
        let json = self
            .run_tx_trace(
                METHOD_TRACE_TRANSACTION,
                data,
                None,
                permit,
                None,
                move |spec, data, ctx| {
                    parity_trace_transaction(
                        spec,
                        &data.block,
                        tx_index,
                        tx_hash,
                        &data.witness,
                        &data.contracts,
                        ctx,
                    )
                },
            )
            .await?;

        record_request_completion(METHOD_TRACE_TRANSACTION, block_num, Some(tx_hash), start);
        Ok(json)
    }
}

#[cfg(test)]
mod tests {
    mod keyless;

    use super::*;
    /// `ErrorReason::ALL` must stay in step with the enum, and the labels must be unique —
    /// a duplicate would silently merge two outcomes into one series.
    #[test]
    fn error_reason_labels_are_unique_and_complete() {
        let labels: Vec<_> = ErrorReason::ALL.iter().map(|r| r.as_str()).collect();
        let mut sorted = labels.clone();
        sorted.sort_unstable();
        sorted.dedup();
        assert_eq!(sorted.len(), labels.len(), "duplicate reason label in {labels:?}");
        assert!(labels.contains(&"deadline_witness"), "the alerting label must exist");
    }

    use op_alloy_network::TransactionResponse as _;
    use stateless_common::{RpcClient, RpcClientConfig};
    use stateless_test_utils::mock_rpc::serve;

    use crate::{
        block_data_cache::BlockDataCache,
        data_provider::{
            DEFAULT_WITNESS_TIMEOUT_SECS, NoopContractStore, WitnessFetchConfig,
            test_support::{
                delayed_witness_rpc, fixture_block_data, fixture_wire, noop_contract_cache,
            },
        },
        response_cache::ResponseCacheConfig,
        tracing_executor::{
            TraceLimits,
            tests::{
                call_tracer, cheap_loop_bytecode, synthetic_block_with_bytecode,
                wide_calls_bytecode,
            },
        },
    };

    #[test]
    fn test_rpc_err() {
        let err = rpc_err("test error".to_string());
        assert_eq!(err.code(), -32000);
        assert_eq!(err.message(), "test error");
    }

    #[test]
    fn test_rpc_err_with_long_message() {
        let long_msg = "A".repeat(1000);
        let err = rpc_err(long_msg.clone());
        assert_eq!(err.code(), -32000);
        assert_eq!(err.message(), long_msg);
    }

    #[test]
    fn test_slow_request_threshold() {
        assert_eq!(SLOW_REQUEST_THRESHOLD.as_secs(), 5);
    }

    /// Each `DataProviderError` variant maps to a specific JSON-RPC error code and a
    /// distinct, stable `reason` label — the deadline stages stay separable from
    /// `not_found` even though all three share `-32001`. Lives here rather than in
    /// `data_provider.rs` because the data layer shouldn't import `jsonrpsee` types.
    #[test]
    fn data_provider_error_to_rpc_error_code_mapping() {
        use crate::data_provider::TimeoutStage;

        let tx_hash = B256::from([0x11; 32]);

        let not_found_variants: [(DataProviderError, ErrorReason); 4] = [
            (DataProviderError::TransactionNotFound(tx_hash), ErrorReason::NotFound),
            (DataProviderError::TransactionPending(tx_hash), ErrorReason::NotFound),
            (
                DataProviderError::Timeout {
                    stage: TimeoutStage::Witness,
                    elapsed: Duration::from_secs(8),
                },
                ErrorReason::DeadlineWitness,
            ),
            (
                DataProviderError::Timeout {
                    stage: TimeoutStage::Block,
                    elapsed: Duration::from_secs(13),
                },
                ErrorReason::DeadlineBlock,
            ),
        ];

        for (variant, reason) in not_found_variants {
            let err = data_provider_error_to_rpc_error(&variant);
            assert_eq!(err.code(), -32001, "variant {variant:?} must map to resource-not-found");
            assert_eq!(err.message(), variant.to_string().as_str());
            assert_eq!(error_reason(&variant), reason);
        }

        let pending = DataProviderError::UnsupportedBlockTag(BlockNumberOrTag::Pending);
        assert_eq!(error_reason(&pending), ErrorReason::InvalidParams, "client input, not a fault");
        assert_eq!(data_provider_error_to_rpc_error(&pending).code(), -32602);

        let internal: DataProviderError = eyre::eyre!("boom").into();
        assert_eq!(error_reason(&internal), ErrorReason::Internal);
        let err = data_provider_error_to_rpc_error(&internal);
        assert_eq!(err.code(), -32000);
        assert_eq!(err.message(), "internal error");
    }

    #[test]
    fn test_timed_alias_registration() {
        // Create a module and register dummy methods matching the real method names,
        // then register timed_ aliases the same way into_rpc_module does.
        let mut module = jsonrpsee::server::RpcModule::new(());

        // Register dummy methods for all known RPC methods
        let methods = [
            metrics::METHOD_DEBUG_TRACE_BLOCK_BY_NUMBER,
            metrics::METHOD_DEBUG_TRACE_BLOCK_BY_HASH,
            metrics::METHOD_DEBUG_TRACE_TRANSACTION,
            metrics::METHOD_DEBUG_GET_CACHE_STATUS,
            metrics::METHOD_TRACE_BLOCK,
            metrics::METHOD_TRACE_TRANSACTION,
        ];
        for method in methods {
            module
                .register_method(method, |_, _, _| serde_json::Value::Null)
                .expect("failed to register method");
        }

        // Register timed_ aliases
        for &(alias, existing) in metrics::TIMED_METHOD_ALIASES {
            module.register_alias(alias, existing).expect("failed to register alias");
        }

        let names: Vec<&str> = module.method_names().collect();

        // Verify all original methods are present
        for method in methods {
            assert!(names.contains(&method), "Missing original method: {}", method);
        }

        // Verify all timed_ aliases are present
        for &(alias, _) in metrics::TIMED_METHOD_ALIASES {
            assert!(names.contains(&alias), "Missing timed alias: {}", alias);
        }
    }

    /// A disabled cache (`None`) always reports a bypass, for both cacheable and
    /// non-cacheable variants.
    #[test]
    fn check_cache_disabled_returns_none() {
        for variant in [Some(ResponseVariant::Default), None] {
            let result = check_cache(
                &None,
                CachedResource::DebugTraceBlock,
                B256::ZERO,
                variant,
                "test_method",
                Instant::now(),
            );
            assert!(result.is_none());
        }
    }

    /// A `None` variant (non-cacheable shape) bypasses the lookup entirely — no value and
    /// no hit/miss accounting, even when an entry exists under the same hash. A cacheable
    /// variant hits under the inserted hash and misses under any other — there is no
    /// number indirection left to go stale.
    #[test]
    fn check_cache_hit_miss_and_bypass() {
        let h1 = B256::from([1u8; 32]);
        let h2 = B256::from([2u8; 32]);
        let inserted = RawJson::try_new(&serde_json::json!({"v": 1})).expect("serialize");
        let cache = ResponseCache::new(ResponseCacheConfig::new(1_000_000, 100));
        cache.insert(CachedResource::DebugTraceBlock, h1, ResponseVariant::Default, &inserted);
        let cache = Some(cache);
        let check = |hash, variant| {
            check_cache(&cache, CachedResource::DebugTraceBlock, hash, variant, "m", Instant::now())
        };
        let stats = || {
            let s = cache.as_ref().unwrap().stats();
            (s.hits, s.misses)
        };

        assert!(check(h1, None).is_none());
        assert_eq!(stats(), (0, 0), "bypass must not touch accounting");

        let hit = check(h1, Some(ResponseVariant::Default)).expect("inserted entry must hit");
        assert!(hit.shares_bytes_with(&inserted), "a hit must serve the inserted bytes");
        assert!(check(h2, Some(ResponseVariant::Default)).is_none());
        assert_eq!(stats(), (1, 1));
    }

    /// End-to-end through the real jsonrpsee reply path: a handler returning [`RawJson`]
    /// must have its bytes spliced verbatim into the JSON-RPC envelope — the property the
    /// whole serialize-once design rests on.
    #[tokio::test]
    async fn raw_json_passes_through_jsonrpsee_verbatim() {
        let mut module = jsonrpsee::server::RpcModule::new(());
        module
            .register_method("echo", |_, _, _| {
                jsonrpsee::ResponsePayload::success(
                    RawJson::try_new(&serde_json::json!({"a": [1, 2], "b": "x"}))
                        .expect("serialize"),
                )
            })
            .unwrap();
        let (resp, _) = module
            .raw_json_request(r#"{"jsonrpc":"2.0","id":1,"method":"echo"}"#, 1)
            .await
            .expect("call must succeed");
        assert!(
            resp.get().contains(r#""result":{"a":[1,2],"b":"x"}"#),
            "reply must contain the raw bytes verbatim: {resp}"
        );
    }

    fn test_context(
        block_data_cache: Option<Arc<BlockDataCache>>,
        response_cache: Option<ResponseCache>,
        chain_config: ChainConfig,
    ) -> RpcContext {
        let url = crate::data_provider::test_support::hanging_url();
        let provider = provider_for(&url, &url, block_data_cache, noop_contract_cache(), 1);
        let trace_pool = TracePool::new(2, TraceLimits::default()).expect("test trace pool");
        RpcContext::new(
            provider,
            Arc::new(chain_config),
            response_cache,
            None,
            trace_pool,
            usize::MAX,
        )
    }

    /// An over-limit body is aborted incrementally during serialization and classified as
    /// `TraceError::Request` (never evicting healthy block data); runtime cancellation/timeout
    /// during serialization maps to `TraceError::Aborted`.
    #[test]
    fn oversized_response_is_discarded() {
        let ctx = TraceExecutionContext::new(crate::tracing_executor::TraceLimits::default());
        let body = serde_json::json!({ "trace": "x".repeat(4096) });
        let serialized = RawJson::try_new(&body).expect("serialize").byte_len();

        let ok = compute_tx_trace(METHOD_DEBUG_TRACE_TRANSACTION, serialized, ctx.clone(), |_| {
            Ok(&body)
        })
        .expect("exactly at the limit is allowed");
        assert_eq!(ok.byte_len(), serialized);

        let err =
            compute_tx_trace(METHOD_DEBUG_TRACE_TRANSACTION, serialized - 1, ctx.clone(), |_| {
                Ok(&body)
            })
            .expect_err("one byte over is refused");
        assert!(
            matches!(&err, TraceError::Request(m) if m.contains("exceeds") && m.contains("lighter tracer"))
        );

        // Runtime cancellation during serialization surfaces as TraceError::Aborted.
        ctx.cancel.cancel();
        let err = compute_tx_trace(METHOD_DEBUG_TRACE_TRANSACTION, usize::MAX, ctx, |_| Ok(&body))
            .expect_err("cancelled context must abort serialization");
        assert!(matches!(err, TraceError::Aborted(TraceAbort::Cancelled)));
    }

    /// An over-limit streaming block trace is request-attributable (never data-attributable),
    /// and still records EVM execution metrics.
    #[test]
    fn oversized_block_trace_is_request_attributable() {
        let data = crate::data_provider::test_support::fixture_block_data();
        let body = serde_json::json!({ "trace": "x".repeat(4096) });
        let ctx = TraceExecutionContext::new(crate::tracing_executor::TraceLimits::default());
        let err =
            compute_streaming_block_trace(&data, METHOD_TRACE_BLOCK, 16, ctx, |_ctx, emit| {
                emit(body)
            })
            .expect_err("over the limit");
        assert!(
            matches!(err, TraceError::Request(_)),
            "an oversized response must not evict the block that produced it"
        );
    }

    /// The public module never learns an `admin_` method. This repository is public and this
    /// port faces customers; the admin namespace lives on its own loopback listener.
    #[test]
    fn public_module_registers_no_admin_methods() {
        let module = test_context(None, None, ChainConfig::mainnet())
            .into_rpc_module()
            .expect("the public module builds");
        let admin: Vec<_> =
            module.method_names().filter(|name| name.starts_with("admin_")).collect();
        assert!(admin.is_empty(), "admin methods must not reach the public port: {admin:?}");
    }

    /// [`test_context`] with an admission gate installed.
    fn admission_context(
        response_cache: Option<ResponseCache>,
        limiter: Arc<AdmissionLimiter>,
    ) -> RpcContext {
        let mut ctx = test_context(None, response_cache, ChainConfig::mainnet());
        ctx.admission = Some(limiter);
        ctx
    }

    /// A response-cache hit must not need an execution permit.
    ///
    /// This is the whole reason the permit is taken in the handler rather than at the gate: a
    /// hit costs microseconds and no upstream call, so queueing it behind cold traces spends
    /// availability to buy nothing. Here the gate's only permit is already held, and the hit
    /// is still served.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn cache_hit_needs_no_execution_permit() {
        let hash = B256::from([9u8; 32]);
        let body = RawJson::try_new(&serde_json::json!({"cached": true})).expect("serialize");
        let cache = ResponseCache::new(ResponseCacheConfig::new(1_000_000, 100));
        cache.insert(CachedResource::DebugTraceBlock, hash, ResponseVariant::Default, &body);

        let limiter = AdmissionLimiter::new(1, 8, 1);
        let _held = limiter
            .acquire_execution(
                METHOD_DEBUG_TRACE_BLOCK_BY_HASH,
                crate::response_cache::TraceWeight::Normal,
                crate::rpc::middleware::test_support::far(),
            )
            .await
            .expect("the test holds the gate's only permit");

        let ctx = admission_context(Some(cache), Arc::clone(&limiter));
        let served = ctx.trace_block_by_hash(hash, None).await.expect("a hit is served");
        assert!(served.shares_bytes_with(&body), "the cached bytes came back verbatim");
        assert_eq!(limiter.executing(), 1, "the hit took no permit of its own");
    }

    /// A request that cannot get a permit before its budget runs out is refused, not started.
    ///
    /// The distinction the gate exists for: the client sees a retryable `-32013` rather than
    /// waiting out the deadline for a `-32001` it could have been told about immediately.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn permit_wait_past_the_budget_is_refused_not_timed_out() {
        let limiter = AdmissionLimiter::new(1, 8, 1);
        let _held = limiter
            .acquire_execution(
                METHOD_DEBUG_TRACE_BLOCK_BY_HASH,
                crate::response_cache::TraceWeight::Normal,
                crate::rpc::middleware::test_support::far(),
            )
            .await
            .expect("the test holds the gate's only permit");

        let ctx = admission_context(None, Arc::clone(&limiter));
        let started = Instant::now();
        let err = ctx
            .trace_block_by_hash(B256::from([3u8; 32]), None)
            .await
            .expect_err("no permit is available and none will be");
        assert_eq!(err.code(), crate::rpc::admission::QUEUE_FULL_CODE);
        assert_eq!(err.message(), crate::rpc::admission::QUEUE_FULL_MESSAGE);
        assert!(started.elapsed() < Duration::from_secs(5), "refused promptly, not timed out");
    }

    /// Only the memory-hungry shapes pay the heavy sub-cap.
    #[test]
    fn heavy_shapes_are_the_ones_that_can_exhaust_memory() {
        use alloy_rpc_types_trace::geth::{
            GethDebugBuiltInTracerType, GethDebugTracerType, GethDefaultTracingOptions,
        };

        let weight_of = |opts: &GethDebugTracingOptions| RequestShape::classify(opts).weight();
        let builtin = |tracer| GethDebugTracingOptions {
            tracer: Some(GethDebugTracerType::BuiltInTracer(tracer)),
            ..Default::default()
        };

        assert_eq!(
            weight_of(&GethDebugTracingOptions::default()),
            TraceWeight::Heavy,
            "no tracer means the struct logger, which emits a record per executed opcode"
        );
        assert_eq!(
            weight_of(&builtin(GethDebugBuiltInTracerType::CallTracer)),
            TraceWeight::Normal
        );
        assert_eq!(
            weight_of(&builtin(GethDebugBuiltInTracerType::FourByteTracer)),
            TraceWeight::Normal
        );
        assert_eq!(
            weight_of(&builtin(GethDebugBuiltInTracerType::PreStateTracer)),
            TraceWeight::Heavy,
            "a prestate trace over a large block is the shape that has OOM-killed this server"
        );
        // A struct-logger request with non-default flags bypasses the cache, so its size is
        // bounded by nothing we can see up front.
        let flagged = GethDebugTracingOptions {
            config: GethDefaultTracingOptions {
                disable_storage: Some(false),
                ..Default::default()
            },
            ..Default::default()
        };
        assert_eq!(weight_of(&flagged), TraceWeight::Heavy);
    }

    /// [`test_context`] with the block-data cache merely toggled, for the cache-status
    /// tests.
    fn cache_status_context(
        block_data_cache: bool,
        response_cache: Option<ResponseCache>,
    ) -> RpcContext {
        use crate::block_data_cache::BlockDataCache;

        test_context(
            block_data_cache.then(|| Arc::new(BlockDataCache::new(1024 * 1024))),
            response_cache,
            ChainConfig::mainnet(),
        )
    }

    /// Eviction rule at `trace_failure_to_rpc_err`: data errors drop cached block data, while
    /// bounded aborts (`CallFrameLimit`, `Timeout`, etc.) leave healthy block data intact.
    #[tokio::test]
    async fn trace_failure_evicts_block_data_only_for_data_errors() {
        let (syn_spec, syn_data) =
            synthetic_block_with_bytecode(wide_calls_bytecode(50), 5_000_000);
        let (ctx, hash, bc) = cached_ctx(
            syn_spec,
            syn_data,
            TraceLimits { max_call_frames: 10, ..TraceLimits::default() },
            None,
        );
        ctx.trace_block_by_hash(hash, Some(call_tracer())).await.unwrap_err();
        assert_eq!(bc.stats().entry_count, 1, "bounded aborts must not evict healthy block data");

        let mut data = fixture_block_data();
        data.witness = crate::server_db::test_support::empty_light_witness().into();
        let (ctx, hash, bc) =
            cached_ctx(fixture_chain_config(), data, TraceLimits::default(), None);
        ctx.trace_block_by_hash(hash, None).await.unwrap_err();
        assert_eq!(bc.stats().entry_count, 0, "a data error must evict the poisoned entry");
    }

    /// `debug_getCacheStatus` must always report both cache sections, each independently
    /// enabled or `{"status": "disabled"}`.
    #[tokio::test]
    async fn get_cache_status_reports_block_data_cache_section() {
        let ctx = cache_status_context(true, None);
        let status = ctx.get_cache_status().await.unwrap();
        assert_eq!(status["responseCache"]["status"], "disabled");
        assert_eq!(status["blockDataCache"]["entryCount"], 0);
        assert_eq!(status["blockDataCache"]["hits"], 0);

        let ctx = cache_status_context(
            false,
            Some(ResponseCache::new(ResponseCacheConfig::new(1_000_000, 100))),
        );
        let status = ctx.get_cache_status().await.unwrap();
        assert_eq!(status["blockDataCache"]["status"], "disabled");
        assert_eq!(status["responseCache"]["entryCount"], 0);
    }

    #[test]
    fn insert_cache_skips_non_cacheable_variants() {
        let cache = Some(ResponseCache::new(ResponseCacheConfig::new(1_000_000, 100)));
        let result = RawJson::try_new(&serde_json::json!([{"txHash": "0x01"}])).expect("serialize");
        let hash = B256::from([1u8; 32]);

        insert_cache(&cache, CachedResource::DebugTraceBlock, hash, None, "m", &result);
        assert_eq!(cache.as_ref().unwrap().len(), 0);

        insert_cache(
            &cache,
            CachedResource::DebugTraceBlock,
            hash,
            Some(ResponseVariant::Default),
            "m",
            &result,
        );
        assert_eq!(cache.as_ref().unwrap().len(), 1);
    }

    /// A type-malformed `tracerConfig` on a config-reading builtin maps to `-32602 invalid
    /// params` with the tracer's label and the serde error in the message; a valid config
    /// passes the gate and yields a cacheable variant.
    #[test]
    fn invalid_tracer_config_maps_to_invalid_params() {
        let opts: GethDebugTracingOptions = serde_json::from_value(serde_json::json!({
            "tracer": "callTracer",
            "tracerConfig": {"onlyTopCall": "yes-please"},
        }))
        .unwrap();
        let err = classify_and_gate("test_method", &opts).unwrap_err();
        assert_eq!(err.code(), jsonrpsee::types::error::INVALID_PARAMS_CODE);
        assert!(
            err.message().contains("invalid tracerConfig for call_tracer"),
            "message: {}",
            err.message(),
        );

        let opts: GethDebugTracingOptions = serde_json::from_value(serde_json::json!({
            "tracer": "callTracer",
            "tracerConfig": {"onlyTopCall": true},
        }))
        .unwrap();
        assert!(classify_and_gate("test_method", &opts).unwrap().0.is_some());
    }

    #[test]
    fn unsupported_tracer_maps_to_invalid_params() {
        let opts: GethDebugTracingOptions =
            serde_json::from_value(serde_json::json!({"tracer": "erc7562Tracer"})).unwrap();
        let err = classify_and_gate("test_method", &opts).unwrap_err();
        assert_eq!(err.code(), jsonrpsee::types::error::INVALID_PARAMS_CODE);
        assert!(
            err.message().contains("unsupported tracer: erc7562_tracer"),
            "message: {}",
            err.message(),
        );
    }

    #[test]
    fn test_timed_alias_duplicate_rejected() {
        // Registering the same alias twice should fail
        let mut module = jsonrpsee::server::RpcModule::new(());
        module
            .register_method(metrics::METHOD_TRACE_BLOCK, |_, _, _| serde_json::Value::Null)
            .unwrap();
        module
            .register_alias(metrics::TIMED_METHOD_TRACE_BLOCK, metrics::METHOD_TRACE_BLOCK)
            .unwrap();

        // Second registration of the same alias should error
        let result =
            module.register_alias(metrics::TIMED_METHOD_TRACE_BLOCK, metrics::METHOD_TRACE_BLOCK);
        assert!(result.is_err(), "Duplicate alias registration should fail");
    }

    fn fixture_chain_config() -> ChainConfig {
        stateless_test_utils::fixtures::TestFixtures::synthetic_shared()
            .load_chain_config()
            .expect("fixture genesis")
    }

    fn provider_for(
        block_url: &str,
        witness_url: &str,
        block_cache: Option<Arc<BlockDataCache>>,
        contracts: Arc<stateless_db::ContractCache>,
        fetch_timeout_secs: u64,
    ) -> Arc<DataProvider> {
        let rpc = RpcClient::new_with_config(
            &[block_url],
            &[witness_url],
            RpcClientConfig::trace_server(),
            None,
        )
        .unwrap();
        Arc::new(DataProvider::new(
            Arc::new(rpc),
            None,
            block_cache,
            contracts,
            WitnessFetchConfig::with_defaults(DEFAULT_WITNESS_TIMEOUT_SECS),
            Duration::from_secs(fetch_timeout_secs),
            1024,
        ))
    }

    fn cached_ctx(
        config: ChainConfig,
        data: BlockData,
        limits: TraceLimits,
        rc: Option<ResponseCache>,
    ) -> (RpcContext, B256, Arc<BlockDataCache>) {
        let hash = data.block.header.hash;
        let bc = Arc::new(BlockDataCache::new(64 * 1024 * 1024));
        bc.insert(hash, Arc::new(data));
        let mut ctx = test_context(Some(Arc::clone(&bc)), rc, config);
        ctx.trace_pool = TracePool::new(1, limits).unwrap();
        (ctx, hash, bc)
    }

    fn slow_loop_block() -> (ChainConfig, BlockData) {
        synthetic_block_with_bytecode(cheap_loop_bytecode(100_000_000), 10_000_000_000)
    }

    async fn mock_tx_context(
        config: ChainConfig,
        data: BlockData,
        tx_idx: usize,
        reported_idx: usize,
        limits: TraceLimits,
        rc: Option<ResponseCache>,
    ) -> (RpcContext, B256, jsonrpsee::server::ServerHandle) {
        let mut tx = data.block.transactions.as_transactions().unwrap()[tx_idx].clone();
        tx.transaction_index = Some(reported_idx as u64);
        let tx_hash = tx.inner.tx_hash();
        let (handle, url) = serve(tx, |m| {
            m.register_method("eth_getTransactionByHash", |_, tx, _| {
                Ok::<_, jsonrpsee::types::ErrorObjectOwned>(tx.clone())
            })
            .unwrap();
        })
        .await;
        let bc = Arc::new(BlockDataCache::new(64 * 1024 * 1024));
        bc.insert(data.block.header.hash, Arc::new(data));
        let provider = provider_for(&url, &url, Some(bc), noop_contract_cache(), 5);
        let ctx = RpcContext::new(
            provider,
            Arc::new(config),
            rc,
            None,
            TracePool::new(1, limits).unwrap(),
            usize::MAX,
        );
        (ctx, tx_hash, handle)
    }

    /// Offloading keeps cached/async handlers responsive while the trace pool is saturated;
    /// `debug_traceTransaction` caches, serves hits without an admission permit, invalidates on
    /// reorg, verifies tx hashes, and preserves off-thread CPU on failing single-flight traces.
    #[tokio::test(flavor = "multi_thread", worker_threads = 1)]
    async fn trace_pool_offload_tx_cache_and_hash_verification() {
        use stateless_core::light_witness::{LightWitness, LightWitnessExecutor};
        use stateless_test_utils::fixtures::TestFixtures;

        // 1. Cached response & getCacheStatus answer immediately while the sole worker is busy.
        let (syn_spec, heavy) = slow_loop_block();
        let cached_hash = B256::from([0x77; 32]);
        let cached_body = RawJson::try_new(&serde_json::json!([{"cached": true}])).unwrap();
        let rc = ResponseCache::new(ResponseCacheConfig::new(1_000_000, 100));
        rc.insert(
            CachedResource::DebugTraceBlock,
            cached_hash,
            ResponseVariant::Default,
            &cached_body,
        );
        let (ctx, heavy_hash, _) = cached_ctx(syn_spec, heavy, TraceLimits::default(), Some(rc));
        let task = tokio::spawn({
            let ctx = ctx.clone();
            async move { ctx.trace_block_by_hash(heavy_hash, Some(call_tracer())).await }
        });
        while ctx.trace_pool.available_permits() > 0 {
            tokio::task::yield_now().await;
        }
        let t0 = Instant::now();
        let hit = ctx.trace_block_by_hash(cached_hash, None).await.unwrap();
        assert!(hit.shares_bytes_with(&cached_body));
        assert_eq!(ctx.get_cache_status().await.unwrap()["responseCache"]["hits"], 1);
        assert!(t0.elapsed() < Duration::from_millis(250));
        task.abort();
        let _ = task.await;
        tokio::time::timeout(Duration::from_secs(5), ctx.trace_pool.wait_idle()).await.unwrap();

        // 2. Shifted tx index recovery, tx response caching without permit, absent-tx rejection,
        //    and reorg invalidation.
        let fx = TestFixtures::synthetic_shared();
        let (_, bhash) = fx
            .paired_blocks()
            .into_iter()
            .find(|(_, h)| fx.blocks[h].transactions.len() >= 2)
            .unwrap();
        let data = BlockData {
            block: fx.blocks[&bhash].clone(),
            witness: LightWitnessExecutor::from(LightWitness::from(&fx.salt_witnesses[&bhash])),
            contracts: fx.contracts.iter().map(|(h, c)| (*h, c.clone())).collect(),
        };
        let tx1 = data.block.transactions.as_transactions().unwrap()[1].inner.tx_hash();
        let expected = trace_transaction(
            &fixture_chain_config(),
            &data.block,
            1,
            tx1,
            &data.witness,
            &data.contracts,
            call_tracer(),
            TraceExecutionContext::new(TraceLimits::default()),
        )
        .unwrap();
        let tx_cache = ResponseCache::new(ResponseCacheConfig::new(1_000_000, 100));
        let (mut tx_ctx, tx1, _s1) = mock_tx_context(
            fixture_chain_config(),
            data,
            1,
            0,
            TraceLimits::default(),
            Some(tx_cache.clone()),
        )
        .await;
        let limiter = AdmissionLimiter::new(1, 8, 1);
        tx_ctx.admission = Some(Arc::clone(&limiter));

        let first = tx_ctx.trace_transaction(tx1, Some(call_tracer())).await.unwrap();
        assert_eq!(first.as_str(), serde_json::to_string(&expected).unwrap());
        tx_ctx.trace_parity_transaction(tx1).await.unwrap();
        let far = crate::rpc::middleware::test_support::far();
        let held = limiter
            .acquire_execution(METHOD_DEBUG_TRACE_TRANSACTION, TraceWeight::Normal, far)
            .await
            .unwrap();
        let second = tx_ctx.trace_transaction(tx1, Some(call_tracer())).await.unwrap();
        assert!(second.shares_bytes_with(&first));
        drop(held);

        let missing = B256::from([0xdd; 32]);
        let e1 = tx_ctx.trace_transaction(missing, Some(call_tracer())).await.unwrap_err().code();
        let e2 = tx_ctx.trace_parity_transaction(missing).await.unwrap_err().code();
        assert_eq!((e1, e2, tx_cache.len()), (ERROR_CODE_INTERNAL, ERROR_CODE_INTERNAL, 1));
        tx_cache.invalidate_blocks(&[bhash]);
        assert_eq!(tx_cache.len(), 0);

        // 3. Failing single-flight `debug_traceTransaction` preserves off-thread CPU attribution.
        let (w_spec, w_data) = synthetic_block_with_bytecode(wide_calls_bytecode(200), 5_000_000);
        let idx = w_data.block.transactions.len() - 1;
        let lim = TraceLimits { max_call_frames: 20, ..TraceLimits::default() };
        let (w_ctx, w_hash, _s2) = mock_tx_context(w_spec, w_data, idx, idx, lim, None).await;
        let cpu = Arc::new(AtomicU64::new(0));
        let err = crate::middleware::timing::scope_off_thread_cpu(
            Arc::clone(&cpu),
            w_ctx.trace_transaction(w_hash, Some(call_tracer())),
        )
        .await
        .unwrap_err();
        assert!(err.message().contains("call frame limit") && cpu.load(Ordering::Relaxed) > 0);
    }

    /// Pre-fetch `-32602` rejections (JS, bad mux, bad timeout), server ceiling clamping,
    /// independent coalesced deadlines, and post-finish expiry skipping `ResponseCache`.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn early_rejections_timeout_clamping_and_coalesced_deadlines() {
        let ctx = test_context(None, None, ChainConfig::mainnet());
        for (json, needle) in [
            (r#"{"tracer":"{fault:()=>{}}"}"#, "unsupported tracer: js_tracer"),
            (
                r#"{"tracer":"muxTracer","tracerConfig":{"muxTracer":{"callTracer":{}}}}"#,
                "invalid tracerConfig for mux_tracer",
            ),
            (
                r#"{"tracer":"muxTracer","tracerConfig":{"erc7562Tracer":{}}}"#,
                "invalid tracerConfig for mux_tracer",
            ),
            (r#"{"tracer":"callTracer","timeout":"bogus"}"#, "invalid timeout"),
        ] {
            let opts: GethDebugTracingOptions = serde_json::from_str(json).unwrap();
            let err =
                ctx.trace_block_by_hash(B256::from([0x55; 32]), Some(opts)).await.unwrap_err();
            assert_eq!(err.code(), jsonrpsee::types::error::INVALID_PARAMS_CODE);
            assert!(err.message().contains(needle), "{}", err.message());
        }

        // Server ceiling clamps oversized client timeout (`10m` -> 40ms).
        let (spec, data) = slow_loop_block();
        let lim = TraceLimits { timeout: Duration::from_millis(40), ..TraceLimits::default() };
        let (c, hash, _) = cached_ctx(spec, data, lim, None);
        let opts = GethDebugTracingOptions { timeout: Some("10m".into()), ..call_tracer() };
        let err = c.trace_block_by_hash(hash, Some(opts)).await.unwrap_err();
        assert!(err.message().contains("timed out"));

        // Coalesced callers keep independent timeouts; post-finish expiry skips ResponseCache.
        let (spec, data) = slow_loop_block();
        let idx = data.block.transactions.len() - 1;
        let (c, tx_hash, _s) =
            mock_tx_context(spec, data, idx, idx, TraceLimits::default(), None).await;
        let short = GethDebugTracingOptions { timeout: Some("40ms".into()), ..call_tracer() };
        let (s_res, l_res) = tokio::join!(
            c.trace_transaction(tx_hash, Some(short)),
            c.trace_transaction(tx_hash, Some(call_tracer()))
        );
        assert!(s_res.unwrap_err().message().contains("timed out after 40ms") && l_res.is_ok());

        let rc = ResponseCache::new(ResponseCacheConfig::new(1_000_000, 100));
        let mut c = test_context(None, Some(rc.clone()), ChainConfig::mainnet());
        let lim = TraceLimits { timeout: Duration::from_millis(30), ..TraceLimits::default() };
        c.trace_pool = TracePool::new(1, lim).unwrap();
        let key = TraceFlightKey::new(
            CachedResource::DebugTraceBlock,
            B256::from([0x8b; 32]),
            ResponseVariant::Default,
        );
        let late = |_| {
            std::thread::sleep(Duration::from_millis(70));
            Ok(RawJson::try_new(&serde_json::json!([{"late": true}])).unwrap())
        };
        let err = c
            .dispatch_trace_job(
                METHOD_DEBUG_TRACE_BLOCK_BY_HASH,
                key.block_hash,
                Some(key),
                None,
                None,
                late,
            )
            .await
            .unwrap_err();
        c.trace_pool.wait_idle().await;
        assert!(err.message().contains("timed out") && rc.is_empty());
    }

    /// Regression test (geth timeout semantics): a sole caller sending a short `timeout` (50ms) on
    /// an uncached block whose witness takes 250ms must NOT cancel the witness fetch. The witness
    /// completes into `BlockDataCache`, so a fast block succeeds on attempt 1 and a slow-to-trace
    /// block times out only during execution while its retry hits `BlockDataCache` (1 witness RPC).
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn client_timeout_does_not_cancel_slow_witness_fetch_and_warms_cache() {
        let (_, _, wire, _) = fixture_wire();
        let spawn = |fixture: BlockData, wire| async move {
            let hash = fixture.block.header.hash;
            let (b_srv, b_url) =
                serve((fixture.block.clone(), fixture.block.header.clone()), |m| {
                    m.register_method("eth_getHeaderByHash", |_, (_, h), _| {
                        Ok::<_, jsonrpsee::types::ErrorObjectOwned>(h.clone())
                    })
                    .unwrap();
                    m.register_method("eth_getBlockByHash", |_, (b, _), _| {
                        Ok::<_, jsonrpsee::types::ErrorObjectOwned>(b.clone())
                    })
                    .unwrap();
                })
                .await;
            let (w_srv, w_url, hits) = delayed_witness_rpc(Duration::from_millis(250), wire).await;
            let contracts = Arc::new(stateless_db::ContractCache::new(Arc::new(NoopContractStore)));
            contracts.insert(&fixture.contracts.into_iter().collect::<Vec<_>>()).unwrap();
            let bc = Arc::new(BlockDataCache::new(64 * 1024 * 1024));
            let ctx = RpcContext::new(
                provider_for(&b_url, &w_url, Some(Arc::clone(&bc)), contracts, 5),
                Arc::new(fixture_chain_config()),
                None,
                None,
                TracePool::new(2, TraceLimits::default()).unwrap(),
                usize::MAX,
            );
            (ctx, hash, bc, hits, b_srv, w_srv)
        };
        let short = GethDebugTracingOptions { timeout: Some("50ms".into()), ..call_tracer() };

        // Fast block: 250ms witness > 50ms client timeout succeeds on attempt 1 and warms cache.
        let (ctx, hash, bc, hits, _b1, _w1) = spawn(fixture_block_data(), wire.clone()).await;
        ctx.trace_block_by_hash(hash, Some(short.clone()))
            .await
            .expect("witness fetch not aborted");
        ctx.trace_block_by_hash(hash, Some(call_tracer())).await.unwrap();
        assert_eq!((bc.stats().hits, hits.load(Ordering::Relaxed)), (1, 1));

        // Slow-to-trace block: witness warms cache, trace times out at 50ms, retry hits cache.
        let (_, slow) =
            synthetic_block_with_bytecode(cheap_loop_bytecode(2_000_000), 10_000_000_000);
        let (ctx, hash, bc, hits, _b2, _w2) = spawn(slow, wire).await;
        let err = ctx.trace_block_by_hash(hash, Some(short)).await.unwrap_err();
        assert!(err.message().contains("timed out after 50ms") && bc.stats().entry_count == 1);
        ctx.trace_block_by_hash(hash, Some(call_tracer())).await.expect("retry hits warmed cache");
        assert_eq!((bc.stats().hits, hits.load(Ordering::Relaxed)), (1, 1));
    }
}
