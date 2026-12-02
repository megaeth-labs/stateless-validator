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
use stateless_core::chain_spec::ChainSpec;
use tracing::{trace, warn};

use super::{
    admission::{AdmissionError, AdmissionLimiter, ExecutionPermit},
    single_flight::{SharedTraceError, TxTraceFlightKey, TxTraceSingleFlight},
};
use crate::{
    data_provider::{
        BlockData, DataProvider, DataProviderError, SLOW_STAGE_THRESHOLD_MS, TimeoutStage,
    },
    metrics::{
        self, BlockDataEvictionMetrics, CacheStats, DataSourceMetrics, ErrorReason,
        EvmExecutionMetrics, METHOD_DEBUG_TRACE_BLOCK_BY_HASH, METHOD_DEBUG_TRACE_BLOCK_BY_NUMBER,
        METHOD_DEBUG_TRACE_TRANSACTION, METHOD_TRACE_BLOCK, METHOD_TRACE_TRANSACTION,
        ResponseSizeMetrics, RpcGlobalMetrics, SingleFlightMetrics,
    },
    raw_json::RawJson,
    response_cache::{CachedResource, RequestShape, ResponseCache, ResponseVariant, TraceWeight},
    tracing_executor::{TraceAbort, TraceError, TracePool, parse_trace_timeout},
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
    /// Chain specification containing hardfork activation rules.
    chain_spec: Arc<ChainSpec>,
    /// Response cache for HTTP layer caching (None = disabled).
    response_cache: Option<ResponseCache>,
    /// Watch dog for tracking in-flight requests.
    watch_dog: RpcWatchDog,
    /// Inbound admission gate (`None` = disabled, every request executes immediately).
    admission: Option<Arc<AdmissionLimiter>>,
    /// Dedicated blocking worker pool for bounded EVM trace execution.
    trace_pool: TracePool,
    /// Cancellation-safe single-flight map for `debug_traceTransaction`.
    tx_single_flight: TxTraceSingleFlight,
    /// Cap on a single serialized reply body (`--max-response-size`).
    max_response_size: usize,
}

impl RpcContext {
    /// Creates a new RPC context.
    pub fn new(
        data_provider: Arc<DataProvider>,
        chain_spec: Arc<ChainSpec>,
        response_cache: Option<ResponseCache>,
        admission: Option<Arc<AdmissionLimiter>>,
        trace_pool: TracePool,
        max_response_size: usize,
    ) -> Self {
        Self {
            data_provider,
            chain_spec,
            response_cache,
            watch_dog: RpcWatchDog::new(),
            admission,
            trace_pool,
            tx_single_flight: TxTraceSingleFlight::default(),
            max_response_size,
        }
    }

    /// Returns a reference to the watch dog for spawning the checker task.
    pub fn watch_dog(&self) -> &RpcWatchDog {
        &self.watch_dog
    }

    /// Maps a [`TraceError`] to its JSON-RPC error, recording the error metric inside the
    /// handler's task-local scope and evicting cached block data only for [`TraceError::Data`].
    fn trace_failure_to_rpc_err(
        &self,
        method: &'static str,
        block_hash: &B256,
        error: TraceError,
    ) -> jsonrpsee::types::ErrorObjectOwned {
        self.shared_trace_failure_to_rpc_err(method, block_hash, SharedTraceError::from(error))
    }

    /// Maps a [`SharedTraceError`] to its JSON-RPC error, recording per-request metrics on
    /// the handler task and evicting cached block data only for [`SharedTraceError::Data`].
    fn shared_trace_failure_to_rpc_err(
        &self,
        method: &'static str,
        block_hash: &B256,
        error: SharedTraceError,
    ) -> jsonrpsee::types::ErrorObjectOwned {
        let (reason, message, is_data) = match error {
            SharedTraceError::Data(msg) => (ErrorReason::TraceFailed, msg, true),
            SharedTraceError::Request(msg) => (ErrorReason::TraceFailed, msg, false),
            SharedTraceError::Aborted(abort) => {
                let reason = match &abort {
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
                (reason, abort.to_string(), false)
            }
        };
        metrics::record_rpc_error(method, reason);
        if is_data && self.data_provider.evict_block_data(block_hash) {
            BlockDataEvictionMetrics::new_for_method(method).record();
        }
        rpc_err(format!("Trace execution failed: {message}"))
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

    /// Offloads geth-style block tracing and JSON serialization onto [`TracePool`].
    async fn compute_debug_trace(
        &self,
        data: Arc<BlockData>,
        permit: Option<ExecutionPermit>,
        method: &'static str,
        opts: GethDebugTracingOptions,
        requested_timeout: Option<Duration>,
    ) -> Result<RawJson, jsonrpsee::types::ErrorObjectOwned> {
        let block_hash = data.block.header.hash;
        let chain_spec = Arc::clone(&self.chain_spec);
        let max_response_size = self.max_response_size;
        self.trace_pool
            .run(permit, requested_timeout, move |exec_ctx| {
                compute_block_trace(&data, method, max_response_size, || {
                    crate::tracing_executor::trace_block(
                        &chain_spec,
                        &data.block,
                        &data.witness,
                        &data.contracts,
                        opts,
                        exec_ctx,
                    )
                })
            })
            .await
            .map_err(|e| self.trace_failure_to_rpc_err(method, &block_hash, e))
    }

    /// Offloads a single `debug_traceTransaction` replay + serialization onto [`TracePool`],
    /// using [`TxTraceSingleFlight`] for cacheable shapes so concurrent callers share one
    /// execution and cancellation triggers only when the final waiter drops.
    #[allow(clippy::too_many_arguments)]
    async fn run_debug_trace_transaction(
        &self,
        data: Arc<BlockData>,
        tx_hash: B256,
        tx_index: usize,
        variant: Option<ResponseVariant>,
        permit: Option<ExecutionPermit>,
        opts: GethDebugTracingOptions,
        requested_timeout: Option<Duration>,
    ) -> Result<RawJson, jsonrpsee::types::ErrorObjectOwned> {
        let block_hash = data.block.header.hash;
        let max_response_size = self.max_response_size;

        if let Some(variant) = variant {
            let key = TxTraceFlightKey { block_hash, tx_hash, variant };
            let chain_spec = Arc::clone(&self.chain_spec);
            let pool = self.trace_pool.clone();
            let cache = self.response_cache.clone();
            let effective_timeout = self.trace_pool.effective_timeout(requested_timeout);
            let flight_fut =
                self.tx_single_flight.execute(key, move |cancel, cancel_notify| async move {
                    let res = pool
                        .run_cancellable(
                            cancel,
                            Some(cancel_notify),
                            permit,
                            None,
                            move |exec_ctx| {
                                let evm_start = Instant::now();
                                let traced = crate::tracing_executor::trace_transaction(
                                    &chain_spec,
                                    &data.block,
                                    tx_index,
                                    &data.witness,
                                    &data.contracts,
                                    opts,
                                    exec_ctx,
                                )?;
                                EvmExecutionMetrics::new_for_method(METHOD_DEBUG_TRACE_TRANSACTION)
                                    .record(evm_start.elapsed().as_secs_f64(), 1);
                                serialize_trace_output(
                                    &traced,
                                    METHOD_DEBUG_TRACE_TRANSACTION,
                                    max_response_size,
                                )
                            },
                        )
                        .await;
                    match res {
                        Ok((json, cpu_ns)) => {
                            insert_cache(
                                &cache,
                                CachedResource::DebugTraceTransaction(tx_hash),
                                block_hash,
                                Some(variant),
                                METHOD_DEBUG_TRACE_TRANSACTION,
                                &json,
                            );
                            (Ok(json), cpu_ns)
                        }
                        Err(e) => (Err(SharedTraceError::from(e)), 0),
                    }
                });
            let reply = match tokio::time::timeout(effective_timeout, flight_fut).await {
                Ok(reply) => reply,
                Err(_) => {
                    return Err(self.shared_trace_failure_to_rpc_err(
                        METHOD_DEBUG_TRACE_TRANSACTION,
                        &block_hash,
                        SharedTraceError::Aborted(TraceAbort::Timeout {
                            timeout: effective_timeout,
                        }),
                    ));
                }
            };
            crate::middleware::timing::record_off_thread_cpu(reply.cpu_ns);
            reply.outcome.map_err(|e| {
                self.shared_trace_failure_to_rpc_err(METHOD_DEBUG_TRACE_TRANSACTION, &block_hash, e)
            })
        } else {
            let chain_spec = Arc::clone(&self.chain_spec);
            self.trace_pool
                .run(permit, requested_timeout, move |exec_ctx| {
                    let evm_start = Instant::now();
                    let traced = crate::tracing_executor::trace_transaction(
                        &chain_spec,
                        &data.block,
                        tx_index,
                        &data.witness,
                        &data.contracts,
                        opts,
                        exec_ctx,
                    )?;
                    EvmExecutionMetrics::new_for_method(METHOD_DEBUG_TRACE_TRANSACTION)
                        .record(evm_start.elapsed().as_secs_f64(), 1);
                    serialize_trace_output(
                        &traced,
                        METHOD_DEBUG_TRACE_TRANSACTION,
                        max_response_size,
                    )
                })
                .await
                .map_err(|e| {
                    self.trace_failure_to_rpc_err(METHOD_DEBUG_TRACE_TRANSACTION, &block_hash, e)
                })
        }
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
/// and rejects a type-malformed `tracerConfig` on a config-reading builtin — or an unsupported
/// tracer — with `-32602 invalid params`, before any block data is fetched or executed. Returns
/// the cache variant (`Some` only for cacheable shapes), trace weight, and optional client
/// timeout (which [`TracePool`] clamps to the server's configured ceiling).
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
            let requested_timeout = match opts.timeout.as_deref() {
                Some(raw) => match parse_trace_timeout(raw) {
                    Ok(dur) => Some(dur),
                    Err(err) => {
                        metrics::record_rpc_error(method_name, ErrorReason::InvalidParams);
                        return Err(invalid_params_err(err));
                    }
                },
                None => None,
            };
            return Ok((shape.cache_variant(), shape.weight(), requested_timeout));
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
/// Runs a block-trace executor closure and wraps the scaffolding shared by every
/// block-level handler: EVM timing + metrics, the single JSON serialization (straight
/// from the trace output into [`RawJson`] bytes — the tree is never rebuilt as a
/// `serde_json::Value`), the response-size metric, and the slow-stage warning. Returns
/// the typed [`TraceError`] so the caller can key cache hygiene off its data-vs-request
/// discriminant before rendering an RPC error.
fn compute_block_trace<T: serde::Serialize>(
    data: &BlockData,
    method_name: &'static str,
    max_response_size: usize,
    run: impl FnOnce() -> Result<T, TraceError>,
) -> Result<RawJson, TraceError> {
    let start = Instant::now();

    let results = run()?;

    let trace_ms = start.elapsed().as_millis();
    EvmExecutionMetrics::new_for_method(method_name)
        .record(start.elapsed().as_secs_f64(), data.block.transactions.len());

    let json = RawJson::try_new(&results)
        .map_err(|e| TraceError::Request(format!("Serialization failed: {e}")))?;
    // Request-attributable, not data-attributable: the block is fine, the client asked for
    // more output than this process will hand back. That discriminant is what keeps an
    // oversized request from evicting a perfectly good block from the data cache.
    let json =
        check_response_size(json, method_name, max_response_size).map_err(TraceError::Request)?;

    let serialize_ms = start.elapsed().as_millis() - trace_ms;
    let response_size = json.byte_len();
    ResponseSizeMetrics::new_for_method(method_name).record(response_size);

    if trace_ms >= SLOW_STAGE_THRESHOLD_MS || serialize_ms >= SLOW_STAGE_THRESHOLD_MS {
        warn!(
            method = method_name,
            block_number = data.block.header.number,
            tx_count = data.block.transactions.len(),
            trace_ms = trace_ms as u64,
            serialize_ms = serialize_ms as u64,
            response_size_kb = response_size / 1024,
            "block trace slow stages detected"
        );
    }

    Ok(json)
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

/// Serializes a transaction trace into its [`RawJson`] reply body inside the blocking
/// trace worker, enforcing `--max-response-size` and recording the response-size metric.
///
/// Errors return as [`TraceError::Request`] rather than recording RPC error counters directly
/// so the async handler task records the error inside `track_handler_errors`'s task-local scope.
fn serialize_trace_output<T: serde::Serialize>(
    result: &T,
    method_name: &'static str,
    max_response_size: usize,
) -> Result<RawJson, TraceError> {
    let json = RawJson::try_new(result)
        .map_err(|e| TraceError::Request(format!("Serialization failed: {e}")))?;
    let json =
        check_response_size(json, method_name, max_response_size).map_err(TraceError::Request)?;
    ResponseSizeMetrics::new_for_method(method_name).record(json.byte_len());
    Ok(json)
}

/// Discards a reply body that exceeds `--max-response-size`.
///
/// The body has necessarily been built by the time it can be measured, so this does not
/// prevent the peak allocation of any one response. What it prevents is that body being
/// copied again into the JSON-RPC envelope and — for a batch entry — retained there until
/// every sibling entry finishes: it is that accumulation across a batch, not any single
/// response, that has previously exhausted this process's memory. Dropping here also keeps
/// the body out of the response cache, since the caller errors out before inserting.
fn check_response_size(
    json: RawJson,
    method_name: &'static str,
    max_response_size: usize,
) -> Result<RawJson, String> {
    let bytes = json.byte_len();
    if bytes <= max_response_size {
        return Ok(json);
    }
    drop(json);
    metrics::record_response_oversized(method_name);
    warn!(
        method = method_name,
        response_bytes = bytes,
        max_response_size,
        "discarded a response over the configured size limit"
    );
    // Worded here rather than at the two call sites, so both serialization points say the same
    // thing; each still classifies the failure its own way.
    Err(format!(
        "response of {bytes} bytes exceeds the {max_response_size}-byte limit; use a lighter \
         tracer, or request fewer blocks per batch"
    ))
}

/// Records metrics and logs for a completed request.
fn record_request_completion(method_name: &'static str, block_num: u64, start: Instant) {
    let total_ms = start.elapsed().as_secs_f64() * 1000.0;
    metrics::record_rpc_request(method_name, total_ms / 1000.0);

    if start.elapsed() > SLOW_REQUEST_THRESHOLD {
        warn!(
            method = method_name,
            block_number = block_num,
            elapsed_ms = total_ms as u64,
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

        let block_hash = data.block.header.hash;
        let block_num = data.block.header.number;
        let result = self
            .compute_debug_trace(
                data,
                permit,
                METHOD_DEBUG_TRACE_BLOCK_BY_NUMBER,
                opts,
                requested_timeout,
            )
            .await?;

        insert_cache(
            &self.response_cache,
            CachedResource::DebugTraceBlock,
            block_hash,
            variant,
            METHOD_DEBUG_TRACE_BLOCK_BY_NUMBER,
            &result,
        );
        record_request_completion(METHOD_DEBUG_TRACE_BLOCK_BY_NUMBER, block_num, start);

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
        // out of the request's budget rather than added on top of it; the permit is moved into
        // the blocking trace task and released only when execution exits.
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
            .compute_debug_trace(
                data,
                permit,
                METHOD_DEBUG_TRACE_BLOCK_BY_HASH,
                opts,
                requested_timeout,
            )
            .await?;

        // An entry for a non-canonical hash is still the correct answer for that hash —
        // exactly what geth serves — and is unreachable by-number.
        insert_cache(
            &self.response_cache,
            CachedResource::DebugTraceBlock,
            block_hash,
            variant,
            METHOD_DEBUG_TRACE_BLOCK_BY_HASH,
            &result,
        );
        record_request_completion(METHOD_DEBUG_TRACE_BLOCK_BY_HASH, block_num, start);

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

        // Resolve canonical block coordinates first so cacheable shapes can hit the response
        // cache without acquiring an execution permit or fetching block/witness data.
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
        let block_num = data.block.header.number;

        let json = self
            .run_debug_trace_transaction(
                data,
                tx_hash,
                loc.tx_index,
                variant,
                permit,
                opts,
                requested_timeout,
            )
            .await?;

        let elapsed = start.elapsed();
        metrics::record_rpc_request(METHOD_DEBUG_TRACE_TRANSACTION, elapsed.as_secs_f64());

        if elapsed > SLOW_REQUEST_THRESHOLD {
            warn!(
                method = METHOD_DEBUG_TRACE_TRANSACTION,
                tx_hash = %tx_hash,
                block_number = block_num,
                elapsed_ms = elapsed.as_millis() as u64,
                threshold_ms = SLOW_REQUEST_THRESHOLD.as_millis() as u64,
                "RPC request exceeded threshold"
            );
        }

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

        let block_hash = data.block.header.hash;
        let block_num = data.block.header.number;
        let chain_spec = Arc::clone(&self.chain_spec);
        let max_response_size = self.max_response_size;
        let result = self
            .trace_pool
            .run(permit, None, move |exec_ctx| {
                compute_block_trace(&data, METHOD_TRACE_BLOCK, max_response_size, || {
                    crate::tracing_executor::parity_trace_block(
                        &chain_spec,
                        &data.block,
                        &data.witness,
                        &data.contracts,
                        exec_ctx,
                    )
                })
            })
            .await
            .map_err(|e| self.trace_failure_to_rpc_err(METHOD_TRACE_BLOCK, &block_hash, e))?;

        insert_cache(
            &self.response_cache,
            CachedResource::TraceBlock,
            block_hash,
            Some(ResponseVariant::Default),
            METHOD_TRACE_BLOCK,
            &result,
        );
        record_request_completion(METHOD_TRACE_BLOCK, block_num, start);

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

        let block_hash = data.block.header.hash;
        let block_num = data.block.header.number;
        let chain_spec = Arc::clone(&self.chain_spec);
        let max_response_size = self.max_response_size;
        let json = self
            .trace_pool
            .run(permit, None, move |exec_ctx| {
                let evm_start = Instant::now();
                let traced = crate::tracing_executor::parity_trace_transaction(
                    &chain_spec,
                    &data.block,
                    tx_index,
                    &data.witness,
                    &data.contracts,
                    exec_ctx,
                )?;
                EvmExecutionMetrics::new_for_method(METHOD_TRACE_TRANSACTION)
                    .record(evm_start.elapsed().as_secs_f64(), 1);
                serialize_trace_output(&traced, METHOD_TRACE_TRANSACTION, max_response_size)
            })
            .await
            .map_err(|e| self.trace_failure_to_rpc_err(METHOD_TRACE_TRANSACTION, &block_hash, e))?;

        let elapsed = start.elapsed();
        metrics::record_rpc_request(METHOD_TRACE_TRANSACTION, elapsed.as_secs_f64());

        if elapsed > SLOW_REQUEST_THRESHOLD {
            warn!(
                method = METHOD_TRACE_TRANSACTION,
                tx_hash = %tx_hash,
                block_number = block_num,
                elapsed_ms = elapsed.as_millis() as u64,
                threshold_ms = SLOW_REQUEST_THRESHOLD.as_millis() as u64,
                "RPC request exceeded threshold"
            );
        }

        Ok(json)
    }
}

#[cfg(test)]
mod tests;
