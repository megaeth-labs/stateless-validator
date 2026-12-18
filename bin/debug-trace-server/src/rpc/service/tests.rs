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
            call_tracer, cheap_loop_bytecode, synthetic_block_with_bytecode, wide_calls_bytecode,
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

    let not_found_variants: [(DataProviderError, ErrorReason); 6] = [
        (DataProviderError::BlockNotFound(B256::from([0x33; 32])), ErrorReason::NotFound),
        (DataProviderError::TransactionNotFound(tx_hash), ErrorReason::NotFound),
        (DataProviderError::TransactionPending(tx_hash), ErrorReason::NotFound),
        (
            DataProviderError::NonCanonicalBlock {
                block_hash: B256::from([0x22; 32]),
                block_number: 42,
            },
            ErrorReason::NotFound,
        ),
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
                RawJson::try_new(&serde_json::json!({"a": [1, 2], "b": "x"})).expect("serialize"),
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
    chain_spec: ChainSpec,
) -> RpcContext {
    let url = crate::data_provider::test_support::hanging_url();
    let provider = provider_for(&url, &url, block_data_cache, noop_contract_cache(), 1);
    let trace_pool = TracePool::new(2, TraceLimits::default()).expect("test trace pool");
    RpcContext::new(provider, Arc::new(chain_spec), response_cache, None, trace_pool, usize::MAX)
}

/// An over-limit body is aborted incrementally during serialization and classified as
/// `TraceError::ResponseTooLarge` (never evicting healthy block data); runtime cancellation
/// during serialization maps to `TraceError::Aborted`.
#[test]
fn oversized_response_is_discarded() {
    let ctx = TraceExecutionContext::new(crate::tracing_executor::TraceLimits::default());
    let body = serde_json::json!({ "trace": "x".repeat(4096) });
    let serialized = RawJson::try_new(&body).expect("serialize").byte_len();

    let ok =
        compute_tx_trace(METHOD_DEBUG_TRACE_TRANSACTION, serialized, ctx.clone(), |_| Ok(&body))
            .expect("exactly at the limit is allowed");
    assert_eq!(ok.byte_len(), serialized);

    let err = compute_tx_trace(METHOD_DEBUG_TRACE_TRANSACTION, serialized - 1, ctx.clone(), |_| {
        Ok(&body)
    })
    .expect_err("one byte over is refused");
    assert!(matches!(err, TraceError::ResponseTooLarge { limit } if limit == serialized - 1));
    assert!(err.to_string().contains("exceeds") && err.to_string().contains("lighter tracer"));

    // Runtime cancellation during serialization surfaces as TraceError::Aborted.
    ctx.cancel.cancel();
    let err = compute_tx_trace(METHOD_DEBUG_TRACE_TRANSACTION, usize::MAX, ctx, |_| Ok(&body))
        .expect_err("cancelled context must abort serialization");
    assert!(matches!(err, TraceError::Aborted(TraceAbort::Cancelled)));
}

/// An over-limit streaming block trace surfaces as `TraceError::ResponseTooLarge` (never
/// evicting healthy block data) and still records EVM execution metrics.
#[test]
fn oversized_block_trace_is_request_attributable() {
    let data = crate::data_provider::test_support::fixture_block_data();
    let body = serde_json::json!({ "trace": "x".repeat(4096) });
    let ctx = TraceExecutionContext::new(crate::tracing_executor::TraceLimits::default());
    let err =
        compute_streaming_block_trace(&data, METHOD_TRACE_BLOCK, 16, ctx, |_ctx, emit| emit(body))
            .expect_err("over the limit");
    assert!(
        matches!(err, TraceError::ResponseTooLarge { limit: 16 }),
        "an oversized response must not evict the block that produced it"
    );
}

/// The public module never learns an `admin_` method. This repository is public and this
/// port faces customers; the admin namespace lives on its own loopback listener.
#[test]
fn public_module_registers_no_admin_methods() {
    let module = test_context(None, None, ChainSpec::default())
        .into_rpc_module()
        .expect("the public module builds");
    let admin: Vec<_> = module.method_names().filter(|name| name.starts_with("admin_")).collect();
    assert!(admin.is_empty(), "admin methods must not reach the public port: {admin:?}");
}

/// [`test_context`] with an admission gate installed.
fn admission_context(
    response_cache: Option<ResponseCache>,
    limiter: Arc<AdmissionLimiter>,
) -> RpcContext {
    let mut ctx = test_context(None, response_cache, ChainSpec::default());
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
    assert_eq!(weight_of(&builtin(GethDebugBuiltInTracerType::CallTracer)), TraceWeight::Normal);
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
        config: GethDefaultTracingOptions { disable_storage: Some(false), ..Default::default() },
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
        ChainSpec::default(),
    )
}

/// Eviction rule at `trace_failure_to_rpc_err`: data errors drop cached block data, while
/// bounded aborts (`CallFrameLimit`, `Timeout`, etc.) leave healthy block data intact.
#[tokio::test]
async fn trace_failure_evicts_block_data_only_for_data_errors() {
    let (syn_spec, syn_data) = synthetic_block_with_bytecode(wide_calls_bytecode(50), 5_000_000);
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
    let (ctx, hash, bc) = cached_ctx(fixture_chain_spec(), data, TraceLimits::default(), None);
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
fn unsupported_tracer_maps_to_method_not_supported() {
    for (payload, expected_msg) in [
        (serde_json::json!({"tracer": "erc7562Tracer"}), "unsupported tracer: erc7562_tracer"),
        (serde_json::json!({"tracer": "{fault: () => {}}"}), "unsupported tracer: js_tracer"),
        (serde_json::json!({"tracer": "unknownTracer"}), "unsupported tracer: js_tracer"),
        (
            serde_json::json!({"tracer": "muxTracer", "tracerConfig": {"erc7562Tracer": {}}}),
            "unsupported tracer: erc7562_tracer in mux_tracer",
        ),
        (
            serde_json::json!({"tracer": "muxTracer", "tracerConfig": {"{fault: () => {}}": {}}}),
            "unsupported tracer: js_tracer in mux_tracer",
        ),
        (
            serde_json::json!({"tracer": "muxTracer", "tracerConfig": {"unknownTracer": {}}}),
            "unsupported tracer: js_tracer in mux_tracer",
        ),
    ] {
        let opts: GethDebugTracingOptions = serde_json::from_value(payload.clone()).unwrap();
        let err = classify_and_gate("test_method", &opts).unwrap_err();
        assert_eq!(err.code(), ERROR_CODE_UNSUPPORTED, "payload={payload}");
        assert!(err.message().contains(expected_msg), "payload={payload}, msg={}", err.message());
    }
}

#[test]
fn test_timed_alias_duplicate_rejected() {
    // Registering the same alias twice should fail
    let mut module = jsonrpsee::server::RpcModule::new(());
    module.register_method(metrics::METHOD_TRACE_BLOCK, |_, _, _| serde_json::Value::Null).unwrap();
    module.register_alias(metrics::TIMED_METHOD_TRACE_BLOCK, metrics::METHOD_TRACE_BLOCK).unwrap();

    // Second registration of the same alias should error
    let result =
        module.register_alias(metrics::TIMED_METHOD_TRACE_BLOCK, metrics::METHOD_TRACE_BLOCK);
    assert!(result.is_err(), "Duplicate alias registration should fail");
}

fn fixture_chain_spec() -> ChainSpec {
    ChainSpec::from_genesis(
        stateless_test_utils::fixtures::TestFixtures::synthetic_shared()
            .load_genesis()
            .expect("fixture genesis"),
    )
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
    spec: ChainSpec,
    data: BlockData,
    limits: TraceLimits,
    rc: Option<ResponseCache>,
) -> (RpcContext, B256, Arc<BlockDataCache>) {
    let hash = data.block.header.hash;
    let bc = Arc::new(BlockDataCache::new(64 * 1024 * 1024));
    bc.insert(hash, Arc::new(data));
    let mut ctx = test_context(Some(Arc::clone(&bc)), rc, spec);
    ctx.trace_pool = TracePool::new(1, limits).unwrap();
    (ctx, hash, bc)
}

fn slow_loop_block() -> (ChainSpec, BlockData) {
    synthetic_block_with_bytecode(cheap_loop_bytecode(100_000_000), 10_000_000_000)
}

async fn mock_tx_context(
    spec: ChainSpec,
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
        Arc::new(spec),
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
    rc.insert(CachedResource::DebugTraceBlock, cached_hash, ResponseVariant::Default, &cached_body);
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

    // 2. Shifted tx index recovery, tx response caching without permit, absent-tx rejection, and
    //    reorg invalidation.
    let fx = TestFixtures::synthetic_shared();
    let (_, bhash) =
        fx.paired_blocks().into_iter().find(|(_, h)| fx.blocks[h].transactions.len() >= 2).unwrap();
    let data = BlockData {
        block: fx.blocks[&bhash].clone(),
        witness: LightWitnessExecutor::from(LightWitness::from(&fx.salt_witnesses[&bhash])),
        contracts: fx.contracts.iter().map(|(h, c)| (*h, c.clone())).collect(),
    };
    let tx1 = data.block.transactions.as_transactions().unwrap()[1].inner.tx_hash();
    let expected = trace_transaction(
        &fixture_chain_spec(),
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
        fixture_chain_spec(),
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

/// Pre-fetch rejections (`-32004` unsupported tracers, `-32602` invalid configs/timeouts),
/// server ceiling clamping, independent coalesced deadlines, and post-finish expiry skipping
/// `ResponseCache`.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn early_rejections_timeout_clamping_and_coalesced_deadlines() {
    let ctx = test_context(None, None, ChainSpec::default());
    for (json, expected_code, needle) in [
        (r#"{"tracer":"{fault:()=>{}}"}"#, ERROR_CODE_UNSUPPORTED, "unsupported tracer: js_tracer"),
        (
            r#"{"tracer":"erc7562Tracer"}"#,
            ERROR_CODE_UNSUPPORTED,
            "unsupported tracer: erc7562_tracer",
        ),
        (
            r#"{"tracer":"muxTracer","tracerConfig":{"erc7562Tracer":{}}}"#,
            ERROR_CODE_UNSUPPORTED,
            "unsupported tracer: erc7562_tracer in mux_tracer",
        ),
        (
            r#"{"tracer":"muxTracer","tracerConfig":{"{fault:()=>{}}":{}}}"#,
            ERROR_CODE_UNSUPPORTED,
            "unsupported tracer: js_tracer in mux_tracer",
        ),
        (
            r#"{"tracer":"muxTracer","tracerConfig":{"muxTracer":{"callTracer":{}}}}"#,
            jsonrpsee::types::error::INVALID_PARAMS_CODE,
            "invalid tracerConfig for mux_tracer",
        ),
        (
            r#"{"tracer":"callTracer","tracerConfig":{"onlyTopCall":"yes"}}"#,
            jsonrpsee::types::error::INVALID_PARAMS_CODE,
            "invalid tracerConfig for call_tracer",
        ),
        (
            r#"{"tracer":"callTracer","timeout":"bogus"}"#,
            jsonrpsee::types::error::INVALID_PARAMS_CODE,
            "invalid timeout",
        ),
    ] {
        let opts: GethDebugTracingOptions = serde_json::from_str(json).unwrap();
        let err = ctx.trace_block_by_hash(B256::from([0x55; 32]), Some(opts)).await.unwrap_err();
        assert_eq!(err.code(), expected_code, "json={json}");
        assert!(err.message().contains(needle), "json={json}, msg={}", err.message());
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
    let mut c = test_context(None, Some(rc.clone()), ChainSpec::default());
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
        let (b_srv, b_url) = serve((fixture.block.clone(), fixture.block.header.clone()), |m| {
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
            Arc::new(fixture_chain_spec()),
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
    ctx.trace_block_by_hash(hash, Some(short.clone())).await.expect("witness fetch not aborted");
    ctx.trace_block_by_hash(hash, Some(call_tracer())).await.unwrap();
    assert_eq!((bc.stats().hits, hits.load(Ordering::Relaxed)), (1, 1));

    // Slow-to-trace block: witness warms cache, trace times out at 50ms, retry hits cache.
    let (_, slow) = synthetic_block_with_bytecode(cheap_loop_bytecode(2_000_000), 10_000_000_000);
    let (ctx, hash, bc, hits, _b2, _w2) = spawn(slow, wire).await;
    let err = ctx.trace_block_by_hash(hash, Some(short)).await.unwrap_err();
    assert!(err.message().contains("timed out after 50ms") && bc.stats().entry_count == 1);
    ctx.trace_block_by_hash(hash, Some(call_tracer())).await.expect("retry hits warmed cache");
    assert_eq!((bc.stats().hits, hits.load(Ordering::Relaxed)), (1, 1));
}

/// Oversized struct-logger and streaming responses return `-32008` (`OVERSIZED_RESPONSE_CODE`)
/// with structured `data` without evicting cached block data, while genuine internal/limit/timeout
/// failures remain `-32000`.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn oversized_struct_log_and_response_map_to_32008_with_data() {
    let assert_oversized = |err: jsonrpsee::types::ErrorObjectOwned, limit: u64| {
        assert_eq!(err.code(), jsonrpsee::types::error::OVERSIZED_RESPONSE_CODE);
        assert!(
            err.message().contains(jsonrpsee::types::error::OVERSIZED_RESPONSE_MSG),
            "message: {}",
            err.message()
        );
        let data: String =
            serde_json::from_str(err.data().expect("structured data").get()).unwrap();
        assert_eq!(data, format!("Exceeded max limit of {limit}"));
    };

    // 1. StructLogBudget abort -> -32008 with limit in `data`, block data kept cached.
    let (spec, data) = synthetic_block_with_bytecode(cheap_loop_bytecode(25_000), 10_000_000);
    let budget = 16 * 1024;
    let limits = TraceLimits { max_struct_log_bytes: budget, ..TraceLimits::default() };
    let (ctx, hash, bc) = cached_ctx(spec, data, limits, None);
    let err = ctx.trace_block_by_hash(hash, None).await.unwrap_err();
    assert_oversized(err, budget);
    assert_eq!(bc.stats().entry_count, 1, "struct-log budget abort must not evict block data");

    // 2. Streaming block response (`RawJsonError::TooLarge`) -> -32008, block data kept cached.
    let (mut ctx, hash, bc) =
        cached_ctx(fixture_chain_spec(), fixture_block_data(), TraceLimits::default(), None);
    ctx.max_response_size = 16;
    let err = ctx.trace_block(BlockId::hash(hash)).await.unwrap_err();
    assert_oversized(err, 16);
    assert_eq!(bc.stats().entry_count, 1, "oversized block reply must not evict block data");

    // 3. Single-transaction response (`RawJsonError::TooLarge`) -> -32008.
    let data = fixture_block_data();
    let (mut tx_ctx, tx_hash, _srv) =
        mock_tx_context(fixture_chain_spec(), data, 0, 0, TraceLimits::default(), None).await;
    tx_ctx.max_response_size = 16;
    let err = tx_ctx.trace_transaction(tx_hash, Some(call_tracer())).await.unwrap_err();
    assert_oversized(err, 16);

    // 4. Genuine execution/limit/timeout/data failures remain -32000 with no oversized data.
    let (w_spec, w_data) = synthetic_block_with_bytecode(wide_calls_bytecode(50), 5_000_000);
    let (ctx, hash, _) = cached_ctx(
        w_spec,
        w_data,
        TraceLimits { max_call_frames: 10, ..TraceLimits::default() },
        None,
    );
    let err = ctx.trace_block_by_hash(hash, Some(call_tracer())).await.unwrap_err();
    assert_eq!(err.code(), ERROR_CODE_INTERNAL);
    assert!(err.data().is_none());

    let mut bad = fixture_block_data();
    bad.witness = crate::server_db::test_support::empty_light_witness().into();
    let (ctx, hash, _) = cached_ctx(fixture_chain_spec(), bad, TraceLimits::default(), None);
    let err = ctx.trace_block_by_hash(hash, None).await.unwrap_err();
    assert_eq!(err.code(), ERROR_CODE_INTERNAL);
    assert!(err.data().is_none());
}

/// `"pending"` resolves as `"latest"` on both `debug_traceBlockByNumber` and `trace_block`;
/// `trace_block` accepts all `BlockId` forms (number, tag, 32-byte hash, EIP-1898 objects
/// including `requireCanonical`); non-standard tags (e.g. `"certified"`) remain `-32602`.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn pending_tag_and_trace_block_block_id_variants() {
    let fixture = fixture_block_data();
    let block_num = fixture.block.header.number;
    let block_hash = fixture.block.header.hash;
    let canonical_header = fixture.block.header.clone();
    let mut orphan_header = canonical_header.clone();
    orphan_header.inner.extra_data = alloy_primitives::Bytes::from_static(b"orphan");
    let other_hash = orphan_header.hash_slow();
    orphan_header.hash = other_hash;

    let (srv, url) = serve((canonical_header, orphan_header), |m| {
        m.register_method("eth_getHeaderByNumber", |params, (canon, _), _| {
            let (tag,): (BlockNumberOrTag,) = params.parse().unwrap();
            assert_ne!(
                tag,
                BlockNumberOrTag::Pending,
                "pending tag must be translated to latest upstream"
            );
            Ok::<_, jsonrpsee::types::ErrorObjectOwned>(canon.clone())
        })
        .unwrap();
        m.register_method("eth_getHeaderByHash", |params, (canon, orphan), _| {
            let (h,): (B256,) = params.parse().unwrap();
            let header = if h == canon.hash { canon.clone() } else { orphan.clone() };
            Ok::<_, jsonrpsee::types::ErrorObjectOwned>(header)
        })
        .unwrap();
    })
    .await;

    let bc = Arc::new(BlockDataCache::new(64 * 1024 * 1024));
    bc.insert(block_hash, Arc::new(fixture));
    let ctx = RpcContext::new(
        provider_for(&url, &url, Some(bc), noop_contract_cache(), 5),
        Arc::new(fixture_chain_spec()),
        None,
        None,
        TracePool::new(2, TraceLimits::default()).unwrap(),
        usize::MAX,
    );
    let module = ctx.into_rpc_module().unwrap();

    let call = |method: &str, params: serde_json::Value| {
        let req =
            serde_json::json!({"jsonrpc": "2.0", "id": 1, "method": method, "params": params})
                .to_string();
        let module = module.clone();
        async move {
            let (resp, _) = module.raw_json_request(&req, 1).await.unwrap();
            serde_json::from_str::<serde_json::Value>(resp.get()).unwrap()
        }
    };

    // debug_traceBlockByNumber("pending") matches numeric block trace.
    let num_hex = format!("{block_num:#x}");
    let by_num =
        call("debug_traceBlockByNumber", serde_json::json!([num_hex, {"tracer": "callTracer"}]))
            .await;
    let by_pending =
        call("debug_traceBlockByNumber", serde_json::json!(["pending", {"tracer": "callTracer"}]))
            .await;
    assert_eq!(by_pending["result"], by_num["result"]);
    assert!(by_pending["result"].is_array());

    // trace_block accepts numeric, pending, bare 32-byte hash, EIP-1898 blockNumber/blockHash,
    // and canonical requireCanonical=true — all returning identical Parity traces.
    let expected_parity = call("trace_block", serde_json::json!([num_hex])).await;
    assert!(expected_parity["result"].is_array());
    for param in [
        serde_json::json!("pending"),
        serde_json::json!(block_hash),
        serde_json::json!({"blockNumber": num_hex}),
        serde_json::json!({"blockNumber": "pending"}),
        serde_json::json!({"blockHash": block_hash}),
        serde_json::json!({"blockHash": block_hash, "requireCanonical": false}),
        serde_json::json!({"blockHash": block_hash, "requireCanonical": true}),
    ] {
        let resp = call("trace_block", serde_json::json!([param])).await;
        assert_eq!(resp["result"], expected_parity["result"], "param={param}");
    }

    // EIP-1898 requireCanonical=true rejects a non-canonical block hash with -32001.
    let non_canon = call(
        "trace_block",
        serde_json::json!([{"blockHash": other_hash, "requireCanonical": true}]),
    )
    .await;
    assert_eq!(non_canon["error"]["code"], ERROR_CODE_NOT_FOUND);

    // Non-standard tags remain rejected with -32602.
    for (method, params) in [
        ("debug_traceBlockByNumber", serde_json::json!(["certified", {}])),
        ("trace_block", serde_json::json!(["certified"])),
    ] {
        let resp = call(method, params).await;
        assert_eq!(
            resp["error"]["code"],
            jsonrpsee::types::error::INVALID_PARAMS_CODE,
            "method={method}"
        );
    }

    srv.stop().unwrap();
}

fn recorded_error_count(
    snap: &[(
        metrics_util::CompositeKey,
        Option<::metrics::Unit>,
        Option<::metrics::SharedString>,
        metrics_util::debugging::DebugValue,
    )],
    method: &str,
    reason: &str,
) -> u64 {
    snap.iter()
        .filter_map(|(ck, _, _, val)| {
            let k = ck.key();
            if k.name() != "debug_trace_rpc_errors_total" {
                return None;
            }
            let labels: Vec<(&str, &str)> = k.labels().map(|l| (l.key(), l.value())).collect();
            if labels.contains(&("method", method)) && labels.contains(&("reason", reason)) {
                match val {
                    metrics_util::debugging::DebugValue::Counter(v) => Some(*v),
                    _ => None,
                }
            } else {
                None
            }
        })
        .sum()
}

/// `trace_transaction` returns `null` only when the transaction is genuinely missing or still
/// pending, and propagates fetch timeouts (both tx-lookup and witness timeouts) as EIP-1474
/// `-32002` (`Resource unavailable`) RPC errors with `deadline_block` / `deadline_witness`
/// metric attribution rather than `-32001` or silent `null`.
#[test]
fn trace_transaction_returns_null_on_not_found_and_errors_on_timeout() {
    use metrics_util::debugging::DebuggingRecorder;

    let recorder = DebuggingRecorder::new();
    let snapshotter = recorder.snapshotter();
    let rt = tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap();

    ::metrics::with_local_recorder(&recorder, || {
        rt.block_on(async {
            let fixture = fixture_block_data();
            let mined_tx = fixture.block.transactions.as_transactions().unwrap()[0].clone();
            let tx_hash = mined_tx.inner.tx_hash();
            let mut pending_tx = mined_tx.clone();
            pending_tx.block_hash = None;
            pending_tx.transaction_index = None;

            let make_ctx = |block_url: &str, witness_url: &str| {
                let cfg = RpcClientConfig {
                    rpc_retry: stateless_common::BackoffPolicy::new(
                        Duration::from_millis(1),
                        Duration::from_millis(2),
                    ),
                    per_attempt_timeout: Duration::from_millis(100),
                    ..RpcClientConfig::trace_server()
                };
                let rpc =
                    RpcClient::new_with_config(&[block_url], &[witness_url], cfg, None).unwrap();
                let provider = Arc::new(DataProvider::new(
                    Arc::new(rpc),
                    None,
                    None,
                    noop_contract_cache(),
                    WitnessFetchConfig::with_defaults(1),
                    Duration::from_millis(300),
                    1024,
                ));
                RpcContext::new(
                    provider,
                    Arc::new(fixture_chain_spec()),
                    None,
                    None,
                    TracePool::new(1, TraceLimits::default()).unwrap(),
                    usize::MAX,
                )
            };

            // 1. TransactionNotFound (`eth_getTransactionByHash` -> null) returns JSON `null`.
            let (srv_none, url_none) = serve((), |m| {
                m.register_method("eth_getTransactionByHash", |_, _, _| {
                    Ok::<_, jsonrpsee::types::ErrorObjectOwned>(serde_json::Value::Null)
                })
                .unwrap();
            })
            .await;
            let res =
                make_ctx(&url_none, &url_none).trace_parity_transaction(tx_hash).await.unwrap();
            assert_eq!(res.as_str(), "null");
            srv_none.stop().unwrap();

            // 2. TransactionPending (no block_hash) returns JSON `null`.
            let (srv_pending, url_pending) = serve(pending_tx, |m| {
                m.register_method("eth_getTransactionByHash", |_, tx, _| {
                    Ok::<_, jsonrpsee::types::ErrorObjectOwned>(tx.clone())
                })
                .unwrap();
            })
            .await;
            let res = make_ctx(&url_pending, &url_pending)
                .trace_parity_transaction(tx_hash)
                .await
                .unwrap();
            assert_eq!(res.as_str(), "null");
            srv_pending.stop().unwrap();

            // 3. Block/tx lookup Timeout propagates as -32002 (NOT -32001, NOT `null`).
            let hanging = crate::data_provider::test_support::hanging_url();
            let err = make_ctx(&hanging, &hanging)
                .trace_parity_transaction(tx_hash)
                .await
                .expect_err("lookup timeout must propagate as RPC error");
            assert_eq!(err.code(), ERROR_CODE_RESOURCE_UNAVAILABLE);
            assert_ne!(err.code(), ERROR_CODE_NOT_FOUND);
            assert!(err.message().contains("exceeded deadline"), "message: {}", err.message());

            // 4. Witness fetch Timeout after successful tx resolution propagates as -32002.
            let (srv_block, url_block) = serve((mined_tx, fixture.block.clone()), |m| {
                m.register_method("eth_getTransactionByHash", |_, (tx, _), _| {
                    Ok::<_, jsonrpsee::types::ErrorObjectOwned>(tx.clone())
                })
                .unwrap();
                m.register_method("eth_getBlockByHash", |_, (_, b), _| {
                    Ok::<_, jsonrpsee::types::ErrorObjectOwned>(b.clone())
                })
                .unwrap();
            })
            .await;
            let err = make_ctx(&url_block, &hanging)
                .trace_parity_transaction(tx_hash)
                .await
                .expect_err("witness timeout must propagate as RPC error");
            assert_eq!(err.code(), ERROR_CODE_RESOURCE_UNAVAILABLE);
            assert_ne!(err.code(), ERROR_CODE_NOT_FOUND);
            assert!(
                err.message().contains("witness fetch exceeded deadline"),
                "msg: {}",
                err.message()
            );
            srv_block.stop().unwrap();
        })
    });

    let snap = snapshotter.snapshot().into_vec();
    assert_eq!(
        recorded_error_count(&snap, METHOD_TRACE_TRANSACTION, ErrorReason::DeadlineBlock.as_str()),
        1
    );
    assert_eq!(
        recorded_error_count(
            &snap,
            METHOD_TRACE_TRANSACTION,
            ErrorReason::DeadlineWitness.as_str()
        ),
        1
    );
}

/// `trace_block({"blockHash": "0x...", "requireCanonical": true})` for a non-existent hash
/// fast-fails in milliseconds with `-32001` and `reason="not_found"` (zero retry spin, never
/// `reason="deadline_block"`).
#[test]
fn trace_block_require_canonical_missing_hash_fast_fails_as_not_found() {
    use std::sync::atomic::AtomicUsize;

    use metrics_util::debugging::DebuggingRecorder;

    let recorder = DebuggingRecorder::new();
    let snapshotter = recorder.snapshotter();
    let rt = tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap();
    let hits = Arc::new(AtomicUsize::new(0));
    let hits_for_srv = Arc::clone(&hits);

    let (resp, elapsed) = ::metrics::with_local_recorder(&recorder, || {
        rt.block_on(async {
            let (srv, url) = serve(hits_for_srv, |m| {
                m.register_method("eth_getHeaderByHash", |_, hits, _| {
                    hits.fetch_add(1, Ordering::Relaxed);
                    Ok::<_, jsonrpsee::types::ErrorObjectOwned>(serde_json::Value::Null)
                })
                .unwrap();
            })
            .await;

            let ctx = RpcContext::new(
                provider_for(&url, &url, None, noop_contract_cache(), 5),
                Arc::new(fixture_chain_spec()),
                None,
                None,
                TracePool::new(1, TraceLimits::default()).unwrap(),
                usize::MAX,
            );
            let module = ctx.into_rpc_module().unwrap();
            let missing = B256::repeat_byte(0xde);
            let req = serde_json::json!({
                "jsonrpc": "2.0",
                "id": 1,
                "method": "trace_block",
                "params": [{"blockHash": missing, "requireCanonical": true}]
            })
            .to_string();

            let start = Instant::now();
            let (raw, _) = module.raw_json_request(&req, 1).await.unwrap();
            let elapsed = start.elapsed();
            let resp: serde_json::Value = serde_json::from_str(raw.get()).unwrap();
            srv.stop().unwrap();
            (resp, elapsed)
        })
    });

    assert_eq!(resp["error"]["code"], ERROR_CODE_NOT_FOUND);
    assert!(
        resp["error"]["message"].as_str().unwrap_or_default().contains("not found"),
        "unexpected error: {resp}"
    );
    assert_eq!(hits.load(Ordering::Relaxed), 1, "missing hash must not spin retrying upstream");
    assert!(elapsed < Duration::from_secs(1), "missing hash must fast-fail; elapsed={elapsed:?}");

    let snap = snapshotter.snapshot().into_vec();
    assert_eq!(recorded_error_count(&snap, METHOD_TRACE_BLOCK, ErrorReason::NotFound.as_str()), 1);
    assert_eq!(
        recorded_error_count(&snap, METHOD_TRACE_BLOCK, ErrorReason::DeadlineBlock.as_str()),
        0
    );
}
