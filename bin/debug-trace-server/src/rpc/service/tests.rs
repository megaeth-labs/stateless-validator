use alloy_rpc_types_eth::BlockTransactions;
use op_alloy_network::TransactionResponse;

use super::*;
use crate::{
    block_data_cache::BlockDataCache,
    data_provider::test_support::fixture_block_data,
    response_cache::ResponseCacheConfig,
    tracing_executor::{
        TraceLimits,
        tests::{
            call_tracer, cheap_loop_bytecode, synthetic_block_with_bytecode, wide_calls_bytecode,
        },
    },
};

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

/// Builds an `RpcContext` around a never-called upstream, with the given block-data
/// cache, response cache, and chain spec.
fn test_context(
    block_data_cache: Option<Arc<crate::block_data_cache::BlockDataCache>>,
    response_cache: Option<ResponseCache>,
    chain_spec: ChainSpec,
) -> RpcContext {
    use stateless_common::{RpcClient, RpcClientConfig};

    use crate::data_provider::{
        DEFAULT_WITNESS_TIMEOUT_SECS, WitnessFetchConfig,
        test_support::{hanging_url, noop_contract_cache},
    };

    let url = hanging_url();
    let rpc_client = Arc::new(
        RpcClient::new_with_config(&[&url], &[&url], RpcClientConfig::trace_server(), None)
            .unwrap(),
    );
    let provider = Arc::new(DataProvider::new(
        rpc_client,
        None,
        block_data_cache,
        noop_contract_cache(),
        WitnessFetchConfig::with_defaults(DEFAULT_WITNESS_TIMEOUT_SECS),
        Duration::from_secs(1),
        1024,
    ));
    let trace_pool = TracePool::new(2, crate::tracing_executor::TraceLimits::default())
        .expect("test trace pool");
    RpcContext::new(provider, Arc::new(chain_spec), response_cache, None, trace_pool, usize::MAX)
}

/// An over-limit body is aborted incrementally during serialization and not returned.
#[test]
fn oversized_response_is_discarded() {
    let body = serde_json::json!({ "trace": "x".repeat(4096) });
    let serialized = RawJson::try_new(&body).expect("serialize").byte_len();
    let ctx = TraceExecutionContext::new(crate::tracing_executor::TraceLimits::default());

    let ok = serialize_bounded(&body, METHOD_DEBUG_TRACE_TRANSACTION, serialized, &ctx)
        .expect("exactly at the limit is allowed");
    assert_eq!(ok.byte_len(), serialized);

    let err = serialize_bounded(&body, METHOD_DEBUG_TRACE_TRANSACTION, serialized - 1, &ctx)
        .expect_err("one byte over is refused");
    assert!(matches!(err, TraceError::Request(_)), "oversized must be request-attributable");
    let msg = err.to_string();
    assert!(msg.contains("exceeds"), "the message must say why: {msg}");
    assert!(msg.contains("lighter tracer"), "and what to do about it: {msg}");
}

/// An over-limit block trace is request-attributable, never data-attributable.
///
/// The discriminant matters: `TraceError::Data` drops the block from the block-data cache,
/// and a client asking for too much output is no reason to evict a perfectly good block
/// that other requests are about to want.
#[test]
fn oversized_block_trace_is_request_attributable() {
    let data = crate::data_provider::test_support::fixture_block_data();
    let body = serde_json::json!({ "trace": "x".repeat(4096) });
    let ctx = TraceExecutionContext::new(crate::tracing_executor::TraceLimits::default());
    let err = compute_trace(&data, METHOD_TRACE_BLOCK, 16, ctx, |_ctx| Ok(body))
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
fn heavy_shapes_pay_the_heavy_sub_cap() {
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
        "prestate traces can produce large outputs on big blocks"
    );
    // A struct-logger request with non-default flags bypasses the cache, so its size is
    // bounded by nothing we can see up front.
    let flagged = GethDebugTracingOptions {
        config: GethDefaultTracingOptions { disable_storage: Some(true), ..Default::default() },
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

/// Caches `data`, runs a failing `debug_traceBlockByHash` over it, and returns the
/// entry count left behind — 1 = the failure did not evict, 0 = it did.
async fn entries_left_after_failed_trace(
    chain_spec: ChainSpec,
    data: BlockData,
    opts: Option<GethDebugTracingOptions>,
    max_response_size: usize,
) -> u64 {
    use crate::block_data_cache::BlockDataCache;

    let cache = Arc::new(BlockDataCache::new(64 * 1024 * 1024));
    let hash = data.block.header.hash;
    cache.insert(hash, Arc::new(data));
    let mut ctx = test_context(Some(Arc::clone(&cache)), None, chain_spec);
    ctx.max_response_size = max_response_size;
    ctx.trace_block_by_hash(hash, opts).await.unwrap_err();
    cache.stats().entry_count
}

/// The eviction rule at `trace_failure_to_rpc_err`: a data-attributable failure (a
/// witness that cannot replay the block) drops the cached block data, while a
/// request-attributable one (an oversized response) must not.
#[tokio::test]
async fn trace_failure_evicts_block_data_only_for_data_errors() {
    use stateless_test_utils::fixtures::TestFixtures;

    use crate::{
        data_provider::test_support::fixture_block_data,
        server_db::test_support::empty_light_witness,
    };

    let chain_spec = ChainSpec::from_genesis(
        TestFixtures::synthetic_shared().load_genesis().expect("fixture genesis"),
    );

    // Request-attributable: healthy cached data whose serialized trace exceeds max_response_size.
    let left =
        entries_left_after_failed_trace(chain_spec.clone(), fixture_block_data(), None, 16).await;
    assert_eq!(left, 1, "a request error must not evict");

    // Data-attributable: the same block cached with a witness that cannot replay it.
    let mut data = fixture_block_data();
    data.witness = empty_light_witness().into();
    let left = entries_left_after_failed_trace(chain_spec, data, None, usize::MAX).await;
    assert_eq!(left, 0, "a data error must evict the poisoned entry");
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
    module.register_method(metrics::METHOD_TRACE_BLOCK, |_, _, _| serde_json::Value::Null).unwrap();
    module.register_alias(metrics::TIMED_METHOD_TRACE_BLOCK, metrics::METHOD_TRACE_BLOCK).unwrap();

    // Second registration of the same alias should error
    let result =
        module.register_alias(metrics::TIMED_METHOD_TRACE_BLOCK, metrics::METHOD_TRACE_BLOCK);
    assert!(result.is_err(), "Duplicate alias registration should fail");
}

/// [`test_context`] with `data` pre-cached, traced on a single-worker [`TracePool`] under
/// `limits`; returns the block hash and the block-data cache alongside.
fn cached_block_context(
    chain_spec: ChainSpec,
    data: BlockData,
    limits: TraceLimits,
    response_cache: Option<ResponseCache>,
) -> (RpcContext, B256, Arc<BlockDataCache>) {
    let hash = data.block.header.hash;
    let block_cache = Arc::new(BlockDataCache::new(64 * 1024 * 1024));
    block_cache.insert(hash, Arc::new(data));
    let mut ctx = test_context(Some(Arc::clone(&block_cache)), response_cache, chain_spec);
    ctx.trace_pool = TracePool::new(1, limits).unwrap();
    (ctx, hash, block_cache)
}

/// [`cached_block_context`] whose upstream resolves the transaction at `tx_index` by hash,
/// for end-to-end `debug_traceTransaction` tests; keep the returned server handle alive.
async fn tx_trace_context(
    chain_spec: ChainSpec,
    data: BlockData,
    tx_index: usize,
    limits: TraceLimits,
    response_cache: Option<ResponseCache>,
) -> (RpcContext, B256, jsonrpsee::server::ServerHandle) {
    use stateless_common::{RpcClient, RpcClientConfig};
    use stateless_test_utils::mock_rpc::serve;

    use crate::data_provider::{
        DEFAULT_WITNESS_TIMEOUT_SECS, WitnessFetchConfig, test_support::noop_contract_cache,
    };

    let BlockTransactions::Full(ref txs) = data.block.transactions else {
        panic!("expected full transactions");
    };
    let mut tx = txs[tx_index].clone();
    tx.transaction_index = Some(tx_index as u64);
    let tx_hash = tx.inner.tx_hash();
    let (handle, url) = serve(tx, |module| {
        module
            .register_method("eth_getTransactionByHash", |_params, tx, _| {
                Ok::<_, jsonrpsee::types::ErrorObjectOwned>(tx.clone())
            })
            .unwrap();
    })
    .await;

    let (mut ctx, _, block_cache) = cached_block_context(chain_spec, data, limits, response_cache);
    let rpc_client = Arc::new(
        RpcClient::new_with_config(&[&url], &[&url], RpcClientConfig::trace_server(), None)
            .unwrap(),
    );
    ctx.data_provider = Arc::new(DataProvider::new(
        rpc_client,
        None,
        Some(block_cache),
        noop_contract_cache(),
        WitnessFetchConfig::with_defaults(DEFAULT_WITNESS_TIMEOUT_SECS),
        Duration::from_secs(5),
        1024,
    ));
    (ctx, tx_hash, handle)
}

fn fixture_chain_spec() -> ChainSpec {
    ChainSpec::from_genesis(
        stateless_test_utils::fixtures::TestFixtures::synthetic_shared()
            .load_genesis()
            .expect("fixture genesis"),
    )
}

/// Cached responses and lightweight async RPC handlers remain responsive on a single-worker
/// Tokio runtime even while blocking trace slots are completely saturated by long-running
/// traces.
#[tokio::test(flavor = "multi_thread", worker_threads = 1)]
async fn cached_and_async_handlers_stay_responsive_while_trace_slots_are_saturated() {
    let (chain_spec, heavy_data) =
        synthetic_block_with_bytecode(cheap_loop_bytecode(100_000_000), 10_000_000_000);

    let cached_hash = B256::from([0x77; 32]);
    let cached_body = RawJson::try_new(&serde_json::json!([{"cached": true}])).unwrap();
    let response_cache = ResponseCache::new(ResponseCacheConfig::new(1_000_000, 100));
    response_cache.insert(
        CachedResource::DebugTraceBlock,
        cached_hash,
        ResponseVariant::Default,
        &cached_body,
    );
    let limits = TraceLimits { timeout: Duration::from_secs(5), ..TraceLimits::default() };
    let (ctx, heavy_hash, _) =
        cached_block_context(chain_spec, heavy_data, limits, Some(response_cache));

    // Saturate the single blocking trace worker slot with a long-running trace.
    let ctx_heavy = ctx.clone();
    let heavy_task = tokio::spawn(async move {
        ctx_heavy.trace_block_by_hash(heavy_hash, Some(call_tracer())).await
    });
    let wait_start = Instant::now();
    while ctx.trace_pool.available_permits() > 0 {
        assert!(wait_start.elapsed() < Duration::from_secs(5), "heavy trace did not start");
        tokio::task::yield_now().await;
    }

    // While the single trace worker slot is occupied, both a response-cache hit and
    // `debug_getCacheStatus` must answer promptly on the single Tokio worker thread.
    let check_start = Instant::now();
    let cached_reply = ctx
        .trace_block_by_hash(cached_hash, None)
        .await
        .expect("cached trace must answer immediately");
    assert!(cached_reply.shares_bytes_with(&cached_body));
    let status = ctx.get_cache_status().await.expect("cache status must remain responsive");
    assert_eq!(status["responseCache"]["hits"], 1);
    assert!(
        check_start.elapsed() < Duration::from_millis(250),
        "async handlers were delayed while trace slot was busy: {:?}",
        check_start.elapsed()
    );

    // Dropping the heavy trace cancels it promptly and restores the worker permit.
    heavy_task.abort();
    let _ = heavy_task.await;
    tokio::time::timeout(Duration::from_secs(5), ctx.trace_pool.wait_idle())
        .await
        .expect("cancelled trace did not release its worker permit");
}

/// A bounded trace abort (e.g. call-frame limit) must NOT evict healthy block data from
/// the block-data cache.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn trace_abort_does_not_evict_block_data_cache() {
    let (chain_spec, data) = synthetic_block_with_bytecode(wide_calls_bytecode(100), 5_000_000);
    let limits = TraceLimits { max_call_frames: 10, ..TraceLimits::default() };
    let (ctx, hash, block_cache) = cached_block_context(chain_spec, data, limits, None);

    let err = ctx
        .trace_block_by_hash(hash, Some(call_tracer()))
        .await
        .expect_err("wide call tree must exceed tight call-frame limit");
    assert!(err.message().contains("call frame limit"), "got: {}", err.message());
    assert_eq!(block_cache.stats().entry_count, 1, "limit abort must not evict block data");
}

/// End-to-end `debug_traceTransaction`: the first call replays on the blocking pool and
/// populates `ResponseCache`, a second call serves from cache even while the admission gate's
/// only execution permit is held elsewhere, and invalidating the block drops the entry.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn debug_trace_transaction_populates_serves_and_invalidates_response_cache() {
    let response_cache = ResponseCache::new(ResponseCacheConfig::new(1_000_000, 100));
    let data = fixture_block_data();
    let block_hash = data.block.header.hash;
    let (mut ctx, tx_hash, _server) = tx_trace_context(
        fixture_chain_spec(),
        data,
        0,
        TraceLimits::default(),
        Some(response_cache.clone()),
    )
    .await;
    let limiter = AdmissionLimiter::new(1, 8, 1);
    ctx.admission = Some(Arc::clone(&limiter));

    let first = ctx
        .trace_transaction(tx_hash, Some(call_tracer()))
        .await
        .expect("first tx trace must succeed");
    assert_eq!(response_cache.stats().misses, 1);
    assert_eq!(response_cache.stats().entry_count, 1);

    // Hold the gate's only execution permit: a cache hit must still succeed immediately.
    let _held = limiter
        .acquire_execution(
            METHOD_DEBUG_TRACE_TRANSACTION,
            TraceWeight::Normal,
            crate::rpc::middleware::test_support::far(),
        )
        .await
        .expect("test holds the gate's only permit");
    let second = ctx
        .trace_transaction(tx_hash, Some(call_tracer()))
        .await
        .expect("cached tx trace must succeed without an execution permit");
    assert!(second.shares_bytes_with(&first));
    assert_eq!(response_cache.stats().hits, 1);

    response_cache.invalidate_blocks(&[block_hash]);
    let variant = RequestShape::classify(&call_tracer()).cache_variant().unwrap();
    assert!(
        response_cache
            .get(CachedResource::DebugTraceTransaction(tx_hash), block_hash, variant)
            .is_none(),
        "block invalidation must remove tx entries belonging to that block"
    );
}

/// A failing single-flight `debug_traceTransaction` (e.g., aborting on a call-frame cap) still
/// attributes the blocking worker's CPU nanoseconds back to the request task's off-thread CPU
/// sink.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn single_flight_trace_failure_preserves_off_thread_cpu_attribution() {
    let (chain_spec, data) = synthetic_block_with_bytecode(wide_calls_bytecode(200), 5_000_000);
    let target = data.block.transactions.len() - 1;
    let limits = TraceLimits { max_call_frames: 20, ..TraceLimits::default() };
    let (ctx, tx_hash, _server) = tx_trace_context(chain_spec, data, target, limits, None).await;

    let cpu_sink = Arc::new(AtomicU64::new(0));
    let err = crate::middleware::timing::scope_off_thread_cpu(
        Arc::clone(&cpu_sink),
        ctx.trace_transaction(tx_hash, Some(call_tracer())),
    )
    .await
    .expect_err("tight call-frame cap must abort the single-flight tx trace");
    assert!(err.message().contains("call frame limit"), "got: {}", err.message());
    assert!(
        cpu_sink.load(Ordering::Relaxed) > 0,
        "failing single-flight trace must still attribute worker CPU nanoseconds"
    );
}

/// Custom JS tracers and invalid `muxTracer` sub-tracers (JS sub-tracer keys, nested
/// `muxTracer`, or unsupported sub-tracers) are rejected at the RPC boundary with `-32602`
/// before any upstream fetch or blocking trace execution.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn js_and_invalid_mux_tracers_are_rejected_before_fetch() {
    let ctx = test_context(None, None, ChainSpec::default());
    let cases = [
        serde_json::json!({"tracer": "{ result: function() { return {}; }, fault: function() {} }"}),
        serde_json::json!({"tracer": "muxTracer", "tracerConfig": {"{fault: () => {}}": {}}}),
        serde_json::json!({"tracer": "muxTracer", "tracerConfig": {"muxTracer": {"callTracer": {}}}}),
        serde_json::json!({"tracer": "muxTracer", "tracerConfig": {"erc7562Tracer": {}}}),
    ];
    for raw in cases {
        let opts: GethDebugTracingOptions = serde_json::from_value(raw.clone()).unwrap();
        // The upstream hangs, so only a pre-fetch rejection can answer within the bound.
        let started = Instant::now();
        let by_hash = ctx.trace_block_by_hash(B256::from([0x55; 32]), Some(opts.clone())).await;
        let by_tx = ctx.trace_transaction(B256::from([0x66; 32]), Some(opts)).await;
        assert!(started.elapsed() < Duration::from_secs(1), "{raw}: rejected after a fetch");
        for err in [by_hash.unwrap_err(), by_tx.unwrap_err()] {
            assert_eq!(err.code(), jsonrpsee::types::error::INVALID_PARAMS_CODE, "{raw}");
            assert!(
                err.message().contains("unsupported tracer: js_tracer") ||
                    err.message().contains("invalid tracerConfig for mux_tracer"),
                "{raw}: {}",
                err.message()
            );
        }
    }
}

/// Per-request `timeout` in `GethDebugTracingOptions` is validated up front and clamped to
/// the server's configured trace timeout ceiling, so a client can narrow but never extend it.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn client_trace_timeout_is_validated_and_clamped_to_server_max() {
    let bad_opts = GethDebugTracingOptions {
        timeout: Some("not-a-duration".to_string()),
        ..Default::default()
    };
    let err = classify_and_gate(METHOD_DEBUG_TRACE_BLOCK_BY_HASH, &bad_opts).unwrap_err();
    assert_eq!(err.code(), jsonrpsee::types::error::INVALID_PARAMS_CODE);

    // (server ceiling, client timeout): the shorter of the two must end the endless loop.
    for (server_max, client) in
        [(Duration::from_millis(40), "10m"), (Duration::from_secs(5), "20ms")]
    {
        let (chain_spec, data) =
            synthetic_block_with_bytecode(cheap_loop_bytecode(100_000_000), 10_000_000_000);
        let limits = TraceLimits { timeout: server_max, ..TraceLimits::default() };
        let (ctx, hash, _) = cached_block_context(chain_spec, data, limits, None);
        let opts = GethDebugTracingOptions { timeout: Some(client.to_string()), ..call_tracer() };
        let started = Instant::now();
        let err = ctx
            .trace_block_by_hash(hash, Some(opts))
            .await
            .expect_err("the effective timeout must abort the trace");
        assert!(err.message().contains("timed out"), "{client}: {}", err.message());
        assert!(
            started.elapsed() < Duration::from_secs(2),
            "{client} under a {server_max:?} ceiling must abort promptly, elapsed {:?}",
            started.elapsed()
        );
    }
}

/// Callers of one transaction share an execution but keep their own deadlines: a short client
/// timeout ends only that caller's wait, while the other still receives the completed trace.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn coalesced_tx_trace_callers_keep_their_own_timeouts() {
    let (chain_spec, data) =
        synthetic_block_with_bytecode(cheap_loop_bytecode(100_000_000), 10_000_000_000);
    let target = data.block.transactions.len() - 1;
    let (ctx, tx_hash, _server) =
        tx_trace_context(chain_spec, data, target, TraceLimits::default(), None).await;

    let short = GethDebugTracingOptions { timeout: Some("50ms".to_string()), ..call_tracer() };
    let (short, long) = tokio::join!(
        ctx.trace_transaction(tx_hash, Some(short)),
        ctx.trace_transaction(tx_hash, Some(call_tracer())),
    );
    let short = short.expect_err("the short caller must stop waiting at its own timeout");
    assert!(short.message().contains("timed out after 50ms"), "got: {}", short.message());
    long.expect("the short caller's timeout must not end the shared trace");
}

/// Returns a fixture block containing at least two transactions (alongside its witness and
/// contracts) so transaction-index verification tests can distinguish indices cleanly.
fn multi_tx_fixture_block_data() -> BlockData {
    use stateless_core::light_witness::{LightWitness, LightWitnessExecutor};
    use stateless_test_utils::fixtures::TestFixtures;

    let fixtures = TestFixtures::synthetic_shared();
    let (_, hash) = fixtures
        .paired_blocks()
        .into_iter()
        .find(|(_, hash)| fixtures.blocks[hash].transactions.len() >= 2)
        .expect("fixtures must contain a block with at least two transactions");
    let block = fixtures.blocks[&hash].clone();
    let witness = LightWitnessExecutor::from(LightWitness::from(&fixtures.salt_witnesses[&hash]));
    let contracts = fixtures.contracts.iter().map(|(h, c)| (*h, c.clone())).collect();
    BlockData { block, witness, contracts }
}

/// Builds an `RpcContext` with `data` pre-cached and a custom mock `eth_getTransactionByHash`
/// returning `mock_tx` for every lookup.
async fn custom_tx_lookup_context(
    data: BlockData,
    mock_tx: op_alloy_rpc_types::Transaction,
    response_cache: Option<ResponseCache>,
) -> (RpcContext, jsonrpsee::server::ServerHandle) {
    use stateless_common::{RpcClient, RpcClientConfig};
    use stateless_test_utils::mock_rpc::serve;

    use crate::data_provider::{
        DEFAULT_WITNESS_TIMEOUT_SECS, WitnessFetchConfig, test_support::noop_contract_cache,
    };

    let (handle, url) = serve(mock_tx, |module| {
        module
            .register_method("eth_getTransactionByHash", |_params, tx, _| {
                Ok::<_, jsonrpsee::types::ErrorObjectOwned>(tx.clone())
            })
            .unwrap();
    })
    .await;

    let (mut ctx, _, block_cache) =
        cached_block_context(fixture_chain_spec(), data, TraceLimits::default(), response_cache);
    let rpc_client = Arc::new(
        RpcClient::new_with_config(&[&url], &[&url], RpcClientConfig::trace_server(), None)
            .unwrap(),
    );
    ctx.data_provider = Arc::new(DataProvider::new(
        rpc_client,
        None,
        Some(block_cache),
        noop_contract_cache(),
        WitnessFetchConfig::with_defaults(DEFAULT_WITNESS_TIMEOUT_SECS),
        Duration::from_secs(5),
        1024,
    ));
    (ctx, handle)
}

/// When upstream reports a wrong `tx_index` within the right block, both `debug_traceTransaction`
/// and Parity `trace_transaction` verify the transaction hash, recover the real index, and trace
/// the requested transaction.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn shifted_tx_index_recovers_and_traces_requested_transaction() {
    let data = multi_tx_fixture_block_data();
    let BlockTransactions::Full(ref txs) = data.block.transactions else {
        panic!("expected full transactions");
    };
    let tx0_hash = txs[0].inner.tx_hash();
    let tx1_hash = txs[1].inner.tx_hash();
    assert_ne!(tx0_hash, tx1_hash);

    // Reference traces for the real index-1 transaction.
    let expected_geth = trace_transaction(
        &fixture_chain_spec(),
        &data.block,
        1,
        tx1_hash,
        &data.witness,
        &data.contracts,
        call_tracer(),
        TraceExecutionContext::new(TraceLimits::default()),
    )
    .expect("reference geth trace");
    let expected_parity = parity_trace_transaction(
        &fixture_chain_spec(),
        &data.block,
        1,
        tx1_hash,
        &data.witness,
        &data.contracts,
        TraceExecutionContext::new(TraceLimits::default()),
    )
    .expect("reference parity trace");

    // Upstream returns tx1's block hash but points `transaction_index` at index 0.
    let mut shifted_tx = txs[1].clone();
    shifted_tx.transaction_index = Some(0);
    let response_cache = ResponseCache::new(ResponseCacheConfig::new(1_000_000, 100));
    let (ctx, _server) =
        custom_tx_lookup_context(data, shifted_tx, Some(response_cache.clone())).await;

    let geth_res = ctx
        .trace_transaction(tx1_hash, Some(call_tracer()))
        .await
        .expect("shifted index in same block must recover");
    assert_eq!(geth_res.as_str(), serde_json::to_string(&expected_geth).unwrap());
    assert_eq!(response_cache.len(), 1);

    let parity_res = ctx
        .trace_parity_transaction(tx1_hash)
        .await
        .expect("parity trace must also recover shifted index");
    assert_eq!(parity_res.as_str(), serde_json::to_string(&expected_parity).unwrap());
}

/// When upstream returns a `(block_hash, tx_index)` for a block that does not contain the
/// requested transaction, both `debug_traceTransaction` and Parity `trace_transaction` fail with
/// an internal error without tracing or populating `ResponseCache`.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn mismatched_block_tx_location_errors_without_caching() {
    let data = fixture_block_data();
    let BlockTransactions::Full(ref txs) = data.block.transactions else {
        panic!("expected full transactions");
    };
    let mut wrong_loc_tx = txs[0].clone();
    wrong_loc_tx.transaction_index = Some(0);
    let missing_tx_hash = B256::from([0xdd; 32]);

    let response_cache = ResponseCache::new(ResponseCacheConfig::new(1_000_000, 100));
    let (ctx, _server) =
        custom_tx_lookup_context(data, wrong_loc_tx, Some(response_cache.clone())).await;

    let geth_err = ctx
        .trace_transaction(missing_tx_hash, Some(call_tracer()))
        .await
        .expect_err("absent tx hash in fetched block must fail");
    assert_eq!(geth_err.code(), ERROR_CODE_INTERNAL);
    assert_eq!(response_cache.len(), 0, "mismatched location must not populate ResponseCache");

    let parity_err = ctx
        .trace_parity_transaction(missing_tx_hash)
        .await
        .expect_err("parity trace must return internal error on mismatched block entry");
    assert_eq!(parity_err.code(), ERROR_CODE_INTERNAL);
}

/// A post-await cache hit inside `shared_trace` returns the cached `RawJson` directly and
/// never dispatches duplicate work onto `TracePool`.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn shared_tx_trace_rechecks_response_cache_before_executing() {
    let response_cache = ResponseCache::new(ResponseCacheConfig::new(1_000_000, 100));
    let block_hash = B256::from([0x22; 32]);
    let tx_hash = B256::from([0x33; 32]);
    let variant = RequestShape::classify(&call_tracer()).cache_variant().unwrap();
    let cached_body = RawJson::try_new(&serde_json::json!({"cached": "tx"})).unwrap();
    response_cache.insert(
        CachedResource::DebugTraceTransaction(tx_hash),
        block_hash,
        variant,
        &cached_body,
    );

    let ctx = test_context(None, Some(response_cache), ChainSpec::default());
    let key =
        TraceFlightKey::new(CachedResource::DebugTraceTransaction(tx_hash), block_hash, variant);
    let executed = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let flag = Arc::clone(&executed);
    let reply = ctx
        .shared_trace(
            METHOD_DEBUG_TRACE_TRANSACTION,
            key,
            None,
            Instant::now(),
            None,
            move |_ctx| {
                flag.store(true, Ordering::SeqCst);
                panic!("job must not execute when response cache already holds the entry");
            },
        )
        .await
        .expect("post-await cache hit must succeed");
    assert!(reply.shares_bytes_with(&cached_body));
    assert!(!executed.load(Ordering::SeqCst), "TracePool job must be skipped on cache hit");
}

/// Serialization deadline expiry and cancellation surface as `TraceError::Aborted` rather than
/// being conflated with `TraceError::Request` (oversized response).
#[test]
fn serialization_runtime_abort_maps_to_trace_abort() {
    let payload: Vec<serde_json::Value> =
        (0..20).map(|i| serde_json::json!({"i": i, "data": "z".repeat(8 * 1024)})).collect();

    // Cancelled single-item serialization.
    let ctx = TraceExecutionContext::new(TraceLimits::default());
    ctx.cancel.cancel();
    let err = serialize_bounded(&payload, METHOD_DEBUG_TRACE_TRANSACTION, usize::MAX, &ctx)
        .expect_err("cancelled context must abort serialization");
    assert!(matches!(err, TraceError::Aborted(TraceAbort::Cancelled)), "got: {err:?}");

    // Expired deadline during streaming block serialization.
    let data = fixture_block_data();
    let timeout = Duration::from_millis(1);
    let expired_ctx = TraceExecutionContext {
        limits: TraceLimits { timeout, ..TraceLimits::default() },
        deadline: Instant::now() - Duration::from_secs(1),
        cancel: tokio_util::sync::CancellationToken::new(),
    };
    let err = compute_streaming_block_trace(
        &data,
        METHOD_DEBUG_TRACE_BLOCK_BY_HASH,
        usize::MAX,
        expired_ctx,
        |_ctx, emit| {
            for item in &payload {
                emit(item.clone())?;
            }
            Ok(())
        },
    )
    .expect_err("expired deadline must abort streaming serialization");
    assert!(
        matches!(err, TraceError::Aborted(TraceAbort::Timeout { timeout: t }) if t == timeout),
        "got: {err:?}"
    );
}

/// A short client `timeout` bounds slow pre-trace lookups (`eth_getTransactionByHash`) and slow
/// shared block fetches, returning `TraceTimeout` promptly and releasing admission permits
/// cleanly while concurrent normal-timeout callers on the same in-flight fetch still succeed.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn client_timeout_bounds_pre_trace_prelude_without_disrupting_shared_fetch() {
    use std::sync::atomic::AtomicUsize;

    use stateless_common::{RpcClient, RpcClientConfig};
    use stateless_db::ContractCache;
    use stateless_test_utils::mock_rpc::serve;

    use crate::data_provider::{
        DEFAULT_WITNESS_TIMEOUT_SECS, NoopContractStore, WitnessFetchConfig,
        test_support::{delayed_witness_rpc, fixture_wire},
    };

    // 1. Slow `eth_getTransactionByHash` respects client's short timeout on
    //    `debug_traceTransaction`.
    let (slow_tx_server, slow_tx_url) = serve((), |module| {
        module
            .register_async_method("eth_getTransactionByHash", |_params, _ctx, _| async move {
                tokio::time::sleep(Duration::from_secs(3)).await;
                Ok::<_, jsonrpsee::types::ErrorObjectOwned>(serde_json::Value::Null)
            })
            .unwrap();
    })
    .await;
    let slow_tx_client = Arc::new(
        RpcClient::new_with_config(
            &[&slow_tx_url],
            &[&slow_tx_url],
            RpcClientConfig::trace_server(),
            None,
        )
        .unwrap(),
    );
    let mut tx_ctx = test_context(None, None, fixture_chain_spec());
    tx_ctx.data_provider = Arc::new(DataProvider::new(
        slow_tx_client,
        None,
        None,
        Arc::new(ContractCache::new(Arc::new(NoopContractStore))),
        WitnessFetchConfig::with_defaults(DEFAULT_WITNESS_TIMEOUT_SECS),
        Duration::from_secs(5),
        1024,
    ));
    let short_opts = GethDebugTracingOptions { timeout: Some("50ms".to_string()), ..call_tracer() };
    let started = Instant::now();
    let err = tx_ctx
        .trace_transaction(B256::from([0x44; 32]), Some(short_opts.clone()))
        .await
        .expect_err("short timeout must abort slow tx lookup");
    assert_eq!(err.code(), ERROR_CODE_INTERNAL);
    assert!(err.message().contains("timed out after 50ms"), "got: {}", err.message());
    assert!(started.elapsed() < Duration::from_secs(1), "elapsed {:?}", started.elapsed());
    drop(slow_tx_server);

    // 2. Slow shared block fetch: short-timeout caller fails with `TraceTimeout` (not `-32013`),
    //    drops its admission permit, and concurrent normal-timeout caller succeeds on the same
    //    in-flight witness fetch.
    let (_num, block_hash, wire, _lw) = fixture_wire();
    let fixture = fixture_block_data();
    let block_for_rpc = fixture.block.clone();
    let header_for_rpc = fixture.block.header.clone();
    let (block_server, block_url) = serve((block_for_rpc, header_for_rpc), |module| {
        module
            .register_method("eth_getHeaderByHash", |_p, (_, header), _| {
                Ok::<_, jsonrpsee::types::ErrorObjectOwned>(header.clone())
            })
            .unwrap();
        module
            .register_method("eth_getBlockByHash", |_p, (block, _), _| {
                Ok::<_, jsonrpsee::types::ErrorObjectOwned>(block.clone())
            })
            .unwrap();
    })
    .await;
    let (witness_server, witness_url, witness_hits) =
        delayed_witness_rpc(Duration::from_millis(250), wire).await;

    let contract_cache = Arc::new(ContractCache::new(Arc::new(NoopContractStore)));
    let contract_pairs: Vec<_> = fixture.contracts.into_iter().collect();
    contract_cache.insert(&contract_pairs).expect("seed contract cache");

    let rpc_client = Arc::new(
        RpcClient::new_with_config(
            &[&block_url],
            &[&witness_url],
            RpcClientConfig::trace_server(),
            None,
        )
        .unwrap(),
    );
    let provider = Arc::new(DataProvider::new(
        rpc_client,
        None,
        None,
        contract_cache,
        WitnessFetchConfig::with_defaults(DEFAULT_WITNESS_TIMEOUT_SECS),
        Duration::from_secs(5),
        1024,
    ));
    let limiter = AdmissionLimiter::new(2, 8, 2);
    let trace_pool = TracePool::new(2, TraceLimits::default()).unwrap();
    let ctx = RpcContext::new(
        provider,
        Arc::new(fixture_chain_spec()),
        None,
        Some(Arc::clone(&limiter)),
        trace_pool,
        usize::MAX,
    );

    let short_elapsed = Arc::new(AtomicUsize::new(0));
    let short_elapsed_ref = Arc::clone(&short_elapsed);
    let (short_res, normal_res) = tokio::join!(
        async {
            let t0 = Instant::now();
            let res = ctx.trace_block_by_hash(block_hash, Some(short_opts)).await;
            short_elapsed_ref.store(t0.elapsed().as_millis() as usize, Ordering::Relaxed);
            res
        },
        ctx.trace_block_by_hash(block_hash, Some(call_tracer())),
    );

    let short_err = short_res.expect_err("short-timeout caller must fail promptly");
    assert_eq!(short_err.code(), ERROR_CODE_INTERNAL, "must be TraceTimeout, not -32013");
    assert!(short_err.message().contains("timed out after 50ms"), "got: {}", short_err.message());
    assert!(
        short_elapsed.load(Ordering::Relaxed) < 1000,
        "short-timeout caller waited too long: {}ms",
        short_elapsed.load(Ordering::Relaxed)
    );
    normal_res.expect("concurrent normal-timeout caller must succeed on shared block fetch");
    assert_eq!(
        witness_hits.load(Ordering::Relaxed),
        1,
        "both callers must share one in-flight witness fetch"
    );
    assert_eq!(limiter.executing(), 0, "all admission permits must be released cleanly");

    drop(block_server);
    drop(witness_server);
}

/// Helper spinning up a mock block + delayed witness server wired to an `RpcContext` with
/// optional `BlockDataCache`, for single-flight block fetch lifecycle tests.
async fn delayed_block_fetch_context(
    witness_delay: Duration,
    block_data_cache: Option<Arc<BlockDataCache>>,
) -> (
    RpcContext,
    B256,
    Arc<std::sync::atomic::AtomicUsize>,
    jsonrpsee::server::ServerHandle,
    jsonrpsee::server::ServerHandle,
) {
    use stateless_common::{RpcClient, RpcClientConfig};
    use stateless_db::ContractCache;
    use stateless_test_utils::mock_rpc::serve;

    use crate::data_provider::{
        DEFAULT_WITNESS_TIMEOUT_SECS, NoopContractStore, WitnessFetchConfig,
        test_support::{delayed_witness_rpc, fixture_wire},
    };

    let (_num, block_hash, wire, _lw) = fixture_wire();
    let fixture = fixture_block_data();
    let block_for_rpc = fixture.block.clone();
    let header_for_rpc = fixture.block.header.clone();
    let (block_server, block_url) = serve((block_for_rpc, header_for_rpc), |module| {
        module
            .register_method("eth_getHeaderByHash", |_p, (_, header), _| {
                Ok::<_, jsonrpsee::types::ErrorObjectOwned>(header.clone())
            })
            .unwrap();
        module
            .register_method("eth_getBlockByHash", |_p, (block, _), _| {
                Ok::<_, jsonrpsee::types::ErrorObjectOwned>(block.clone())
            })
            .unwrap();
    })
    .await;
    let (witness_server, witness_url, witness_hits) =
        delayed_witness_rpc(witness_delay, wire).await;

    let contract_cache = Arc::new(ContractCache::new(Arc::new(NoopContractStore)));
    let contract_pairs: Vec<_> = fixture.contracts.into_iter().collect();
    contract_cache.insert(&contract_pairs).expect("seed contract cache");

    let rpc_client = Arc::new(
        RpcClient::new_with_config(
            &[&block_url],
            &[&witness_url],
            RpcClientConfig::trace_server(),
            None,
        )
        .unwrap(),
    );
    let provider = Arc::new(DataProvider::new(
        rpc_client,
        None,
        block_data_cache,
        contract_cache,
        WitnessFetchConfig::with_defaults(DEFAULT_WITNESS_TIMEOUT_SECS),
        Duration::from_secs(5),
        1024,
    ));
    let trace_pool = TracePool::new(2, TraceLimits::default()).unwrap();
    let ctx = RpcContext::new(
        provider,
        Arc::new(fixture_chain_spec()),
        None,
        None,
        trace_pool,
        usize::MAX,
    );
    (ctx, block_hash, witness_hits, block_server, witness_server)
}

/// A sole caller whose short `timeout` expires mid-fetch detaches the in-flight block download
/// into `BlockDataCache` so a follow-up retry hits the cache and calls the witness RPC only once
/// across both attempts.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn sole_short_timeout_caller_detaches_fetch_so_retry_hits_block_data_cache() {
    let block_cache = Arc::new(BlockDataCache::new(64 * 1024 * 1024));
    let (ctx, block_hash, witness_hits, _block_server, _witness_server) =
        delayed_block_fetch_context(Duration::from_millis(250), Some(Arc::clone(&block_cache)))
            .await;

    let short_opts = GethDebugTracingOptions { timeout: Some("50ms".to_string()), ..call_tracer() };
    let err = ctx
        .trace_block_by_hash(block_hash, Some(short_opts))
        .await
        .expect_err("sole short-timeout caller must time out promptly");
    assert!(err.message().contains("timed out after 50ms"), "got: {}", err.message());
    assert_eq!(witness_hits.load(Ordering::Relaxed), 1);

    // Wait for the detached fetch to finish into `BlockDataCache`, then retry.
    let deadline = Instant::now() + Duration::from_secs(2);
    while block_cache.stats().entry_count == 0 {
        assert!(Instant::now() < deadline, "detached fetch did not populate block_data_cache");
        tokio::time::sleep(Duration::from_millis(20)).await;
    }

    ctx.trace_block_by_hash(block_hash, Some(call_tracer()))
        .await
        .expect("follow-up retry must succeed from warmed block_data_cache");
    assert_eq!(block_cache.stats().hits, 1, "retry must hit block_data_cache");
    assert_eq!(
        witness_hits.load(Ordering::Relaxed),
        1,
        "witness RPC must be called only once across both attempts"
    );
}

/// When the primary caller exits on a short timeout while another waiter is still active, the
/// `in_flight` map entry stays intact so a third caller arriving *after* the primary left still
/// coalesces onto the same witness download instead of starting a duplicate fetch.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn short_timeout_primary_does_not_evict_in_flight_entry_for_later_callers() {
    // Disable `block_data_cache` so this strictly exercises multi-waiter `in_flight` retention.
    let (ctx, block_hash, witness_hits, _block_server, _witness_server) =
        delayed_block_fetch_context(Duration::from_millis(300), None).await;

    let short_opts = GethDebugTracingOptions { timeout: Some("50ms".to_string()), ..call_tracer() };
    let (c1, c2, c3) = tokio::join!(
        ctx.trace_block_by_hash(block_hash, Some(short_opts)),
        async {
            tokio::time::sleep(Duration::from_millis(15)).await;
            ctx.trace_block_by_hash(block_hash, Some(call_tracer())).await
        },
        async {
            // Arrives after Caller 1 has timed out at 50ms, while Caller 2's fetch is still live.
            tokio::time::sleep(Duration::from_millis(110)).await;
            ctx.trace_block_by_hash(block_hash, Some(call_tracer())).await
        },
    );

    let err = c1.expect_err("short-timeout primary must time out");
    assert!(err.message().contains("timed out after 50ms"), "got: {}", err.message());
    c2.expect("second waiter must succeed");
    c3.expect("third waiter arriving after primary left must succeed");
    assert_eq!(
        witness_hits.load(Ordering::Relaxed),
        1,
        "all three callers must coalesce onto one witness fetch without re-downloading"
    );
}

/// Rejecting a streaming block trace for exceeding `max_response_size` still records EVM
/// execution duration and tx-count metrics (matching `compute_trace`).
#[test]
fn streaming_block_size_limit_rejection_records_evm_execution_metrics() {
    use metrics_util::debugging::{DebugValue, DebuggingRecorder};

    let data = fixture_block_data();
    let payload = serde_json::json!({"trace": "x".repeat(4096)});
    let ctx = TraceExecutionContext::new(TraceLimits::default());

    let recorder = DebuggingRecorder::new();
    let snapshotter = recorder.snapshotter();
    let err = ::metrics::with_local_recorder(&recorder, || {
        compute_streaming_block_trace(
            &data,
            METHOD_DEBUG_TRACE_BLOCK_BY_HASH,
            32,
            ctx,
            |_ctx, emit| emit(payload),
        )
    })
    .expect_err("tight size cap must reject oversized streaming block trace");
    assert!(matches!(err, TraceError::Request(_)), "got: {err:?}");

    let snapshot = snapshotter.snapshot().into_vec();
    let mut recorded_duration = false;
    let mut recorded_tx_count = false;
    for (key, _, _, value) in snapshot {
        if let DebugValue::Histogram(samples) = value &&
            !samples.is_empty()
        {
            match key.key().name() {
                "debug_trace.evm_execution_seconds" => recorded_duration = true,
                "debug_trace.evm_block_tx_count" => recorded_tx_count = true,
                _ => {}
            }
        }
    }
    assert!(recorded_duration, "evm_execution_seconds must be recorded on size-limit rejection");
    assert!(recorded_tx_count, "evm_block_tx_count must be recorded on size-limit rejection");
}

/// `debug_traceBlockByHash` runs its cache-hit path under caller timeout control so an
/// already-expired effective deadline returns `TraceTimeout` rather than bypassing timeout
/// enforcement and serving a cache hit.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn by_hash_cache_hit_respects_expired_caller_timeout() {
    let hash = B256::from([0x99; 32]);
    let body = RawJson::try_new(&serde_json::json!([{"cached": true}])).expect("serialize");
    let cache = ResponseCache::new(ResponseCacheConfig::new(1_000_000, 100));
    cache.insert(CachedResource::DebugTraceBlock, hash, ResponseVariant::Default, &body);

    let mut ctx = test_context(None, Some(cache.clone()), ChainSpec::default());
    // Zero effective timeout makes `Instant::now() >= waiter_deadline` deterministically true.
    ctx.trace_pool =
        TracePool::new(1, TraceLimits { timeout: Duration::ZERO, ..TraceLimits::default() })
            .unwrap();

    let err = ctx
        .trace_block_by_hash(hash, None)
        .await
        .expect_err("expired caller deadline must reject even on a populated response cache");
    assert_eq!(err.code(), ERROR_CODE_INTERNAL);
    assert!(err.message().contains("timed out"), "got: {}", err.message());
    assert_eq!(cache.stats().hits, 0, "expired request must not record a served cache hit");
}

/// Overlapping identical block traces coalesce through `TraceSingleFlight` and share the
/// rendered `RawJson` directly even when `ResponseCache` is disabled or too small to retain the
/// response.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn overlapping_block_traces_deduplicate_without_response_cache() {
    use std::sync::atomic::AtomicUsize;

    for cache in [None, Some(ResponseCache::new(ResponseCacheConfig::new(32, 4)))] {
        let block_hash = B256::from([0x7a; 32]);
        let variant = RequestShape::classify(&call_tracer()).cache_variant().unwrap();
        let key = TraceFlightKey::new(CachedResource::DebugTraceBlock, block_hash, variant);

        let mut ctx = test_context(None, cache.clone(), ChainSpec::default());
        ctx.trace_pool = TracePool::new(2, TraceLimits::default()).unwrap();

        let executions = Arc::new(AtomicUsize::new(0));
        let (entered_tx, entered_rx) = tokio::sync::oneshot::channel();
        let (release_tx, release_rx) = std::sync::mpsc::channel();
        let exec1 = Arc::clone(&executions);
        let exec2 = Arc::clone(&executions);

        let f1 = ctx.shared_trace(
            METHOD_DEBUG_TRACE_BLOCK_BY_HASH,
            key,
            None,
            Instant::now(),
            None,
            move |_ctx| {
                exec1.fetch_add(1, Ordering::SeqCst);
                let _ = entered_tx.send(());
                let _ = release_rx.recv();
                Ok(RawJson::try_new(&serde_json::json!([{"payload": "x".repeat(256)}])).unwrap())
            },
        );
        let ctx2 = ctx.clone();
        let f2 = async move {
            entered_rx.await.expect("initiator entered blocking worker");
            let handle = tokio::spawn(async move {
                ctx2.shared_trace(
                    METHOD_DEBUG_TRACE_BLOCK_BY_NUMBER,
                    key,
                    None,
                    Instant::now(),
                    None,
                    move |_ctx| {
                        exec2.fetch_add(1, Ordering::SeqCst);
                        panic!("second overlapping request must coalesce, not re-render");
                    },
                )
                .await
            });
            // Let the second caller attach before releasing the blocking worker.
            tokio::time::sleep(Duration::from_millis(30)).await;
            let _ = release_tx.send(());
            handle.await.unwrap()
        };

        let (r1, r2) = tokio::join!(f1, f2);
        let r1 = r1.expect("first caller succeeds");
        let r2 = r2.expect("coalesced caller succeeds");
        assert_eq!(executions.load(Ordering::SeqCst), 1, "trace must render only once");
        assert!(r1.shares_bytes_with(&r2), "both callers must share the exact RawJson bytes");
        if let Some(cache) = &cache {
            assert_eq!(cache.len(), 0, "oversized entry could not be retained in tiny cache");
        }
    }
}

/// If a blocking job's deadline elapses before its result returns, `TracePool` / `shared_trace`
/// must return `TraceTimeout` and must NOT populate `ResponseCache`.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn post_finish_deadline_expiration_prevents_cache_write() {
    let response_cache = ResponseCache::new(ResponseCacheConfig::new(1_000_000, 100));
    let mut ctx = test_context(None, Some(response_cache.clone()), ChainSpec::default());
    ctx.trace_pool = TracePool::new(
        1,
        TraceLimits { timeout: Duration::from_millis(40), ..TraceLimits::default() },
    )
    .unwrap();

    let key = TraceFlightKey::new(
        CachedResource::DebugTraceBlock,
        B256::from([0x8b; 32]),
        ResponseVariant::Default,
    );
    let err = ctx
        .shared_trace(METHOD_DEBUG_TRACE_BLOCK_BY_HASH, key, None, Instant::now(), None, |_ctx| {
            // Simulate a job that crosses its deadline right at completion (e.g. during finish).
            std::thread::sleep(Duration::from_millis(80));
            Ok(RawJson::try_new(&serde_json::json!([{"late": true}])).unwrap())
        })
        .await
        .expect_err("result completing past deadline must be rejected as timeout");
    assert!(err.message().contains("timed out"), "got: {}", err.message());
    // Wait for the blocking worker to exit so any erroneous insert_cache would have run.
    ctx.trace_pool.wait_idle().await;
    assert_eq!(response_cache.len(), 0, "expired result must never be written into ResponseCache");
}
