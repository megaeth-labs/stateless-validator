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

use crate::response_cache::ResponseCacheConfig;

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

    let ok = serialize_bounded(&body, METHOD_DEBUG_TRACE_TRANSACTION, serialized)
        .expect("exactly at the limit is allowed");
    assert_eq!(ok.byte_len(), serialized);

    let err = serialize_bounded(&body, METHOD_DEBUG_TRACE_TRANSACTION, serialized - 1)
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
    let ctx = TraceExecutionContext::new(
        crate::tracing_executor::TraceLimits::default(),
        tokio_util::sync::CancellationToken::new(),
    );
    let err = compute_block_trace(&data, METHOD_TRACE_BLOCK, 16, ctx, |_ctx| Ok(body))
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

/// Cached responses and lightweight async RPC handlers remain responsive on a single-worker
/// Tokio runtime even while blocking trace slots are completely saturated by long-running
/// traces.
#[tokio::test(flavor = "multi_thread", worker_threads = 1)]
async fn cached_and_async_handlers_stay_responsive_while_trace_slots_are_saturated() {
    use alloy_rpc_types_trace::geth::{GethDebugBuiltInTracerType, GethDebugTracerType};

    use crate::{
        block_data_cache::BlockDataCache,
        tracing_executor::{
            TraceLimits,
            tests::{cheap_loop_bytecode, synthetic_block_with_bytecode},
        },
    };

    let (chain_spec, heavy_data) =
        synthetic_block_with_bytecode(cheap_loop_bytecode(100_000_000), 10_000_000_000);
    let heavy_hash = heavy_data.block.header.hash;

    let block_cache = Arc::new(BlockDataCache::new(64 * 1024 * 1024));
    block_cache.insert(heavy_hash, Arc::new(heavy_data));

    let cached_hash = B256::from([0x77; 32]);
    let cached_body = RawJson::try_new(&serde_json::json!([{"cached": true}])).unwrap();
    let response_cache = ResponseCache::new(ResponseCacheConfig::new(1_000_000, 100));
    response_cache.insert(
        CachedResource::DebugTraceBlock,
        cached_hash,
        ResponseVariant::Default,
        &cached_body,
    );

    let mut ctx = test_context(Some(block_cache), Some(response_cache), chain_spec);
    ctx.trace_pool = TracePool::new(
        1,
        TraceLimits { timeout: Duration::from_secs(5), ..TraceLimits::default() },
    )
    .unwrap();

    let call_opts = Some(GethDebugTracingOptions {
        tracer: Some(GethDebugTracerType::BuiltInTracer(GethDebugBuiltInTracerType::CallTracer)),
        ..Default::default()
    });

    // Saturate the single blocking trace worker slot with a long-running trace.
    let ctx_heavy = ctx.clone();
    let heavy_task =
        tokio::spawn(async move { ctx_heavy.trace_block_by_hash(heavy_hash, call_opts).await });

    let wait_start = Instant::now();
    while ctx.trace_pool.available_permits() > 0 {
        assert!(wait_start.elapsed() < Duration::from_secs(5), "heavy trace did not start");
        tokio::time::sleep(Duration::from_millis(5)).await;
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
    let drain_start = Instant::now();
    while ctx.trace_pool.available_permits() == 0 {
        assert!(
            drain_start.elapsed() < Duration::from_secs(5),
            "cancelled trace did not release its worker permit"
        );
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
}

/// A bounded trace abort (e.g. call-frame limit) must NOT evict healthy block data from
/// the block-data cache.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn trace_abort_does_not_evict_block_data_cache() {
    use alloy_rpc_types_trace::geth::{GethDebugBuiltInTracerType, GethDebugTracerType};

    use crate::{
        block_data_cache::BlockDataCache,
        tracing_executor::{
            TraceLimits,
            tests::{synthetic_block_with_bytecode, wide_calls_bytecode},
        },
    };

    let (chain_spec, data) = synthetic_block_with_bytecode(wide_calls_bytecode(100), 5_000_000);
    let hash = data.block.header.hash;
    let block_cache = Arc::new(BlockDataCache::new(64 * 1024 * 1024));
    block_cache.insert(hash, Arc::new(data));

    let mut ctx = test_context(Some(Arc::clone(&block_cache)), None, chain_spec);
    ctx.trace_pool =
        TracePool::new(1, TraceLimits { max_call_frames: 10, ..TraceLimits::default() }).unwrap();

    let opts = Some(GethDebugTracingOptions {
        tracer: Some(GethDebugTracerType::BuiltInTracer(GethDebugBuiltInTracerType::CallTracer)),
        ..Default::default()
    });
    let err = ctx
        .trace_block_by_hash(hash, opts)
        .await
        .expect_err("wide call tree must exceed tight call-frame limit");
    assert!(err.message().contains("call frame limit"), "got: {}", err.message());
    assert_eq!(block_cache.stats().entry_count, 1, "limit abort must not evict block data");
}

/// `debug_traceTransaction` populates and serves from `ResponseCache`, and reorg
/// invalidation by block hash clears the transaction's cached entry too.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn debug_trace_transaction_response_cache_and_invalidation() {
    let block_hash = B256::from([0xaa; 32]);
    let tx_hash = B256::from([0xbb; 32]);
    let body = RawJson::try_new(&serde_json::json!({"gas": 21000})).unwrap();
    let cache = ResponseCache::new(ResponseCacheConfig::new(1_000_000, 100));

    cache.insert(
        CachedResource::DebugTraceTransaction(tx_hash),
        block_hash,
        ResponseVariant::Default,
        &body,
    );
    let hit = cache
        .get(CachedResource::DebugTraceTransaction(tx_hash), block_hash, ResponseVariant::Default)
        .expect("tx trace entry must hit");
    assert!(hit.shares_bytes_with(&body));

    cache.invalidate_blocks(&[block_hash]);
    assert!(
        cache
            .get(
                CachedResource::DebugTraceTransaction(tx_hash),
                block_hash,
                ResponseVariant::Default,
            )
            .is_none(),
        "block invalidation must remove tx entries belonging to that block"
    );
}

/// End-to-end `debug_traceTransaction` handler test: the first call replays on the
/// blocking pool and populates `ResponseCache`, and a second call serves from cache even
/// while the admission gate's only execution permit is held elsewhere.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn debug_trace_transaction_populates_and_serves_from_response_cache() {
    use alloy_rpc_types_eth::BlockTransactions;
    use alloy_rpc_types_trace::geth::{GethDebugBuiltInTracerType, GethDebugTracerType};
    use op_alloy_network::TransactionResponse;
    use stateless_common::{RpcClient, RpcClientConfig};
    use stateless_test_utils::{fixtures::TestFixtures, mock_rpc::serve};

    use crate::{
        block_data_cache::BlockDataCache,
        data_provider::{
            DEFAULT_WITNESS_TIMEOUT_SECS, WitnessFetchConfig,
            test_support::{fixture_block_data, noop_contract_cache},
        },
        tracing_executor::TraceLimits,
    };

    let chain_spec = ChainSpec::from_genesis(
        TestFixtures::synthetic_shared().load_genesis().expect("fixture genesis"),
    );
    let data = fixture_block_data();
    let block_hash = data.block.header.hash;
    let BlockTransactions::Full(ref txs) = data.block.transactions else {
        panic!("expected full fixture block");
    };
    let target_tx = txs[0].clone();
    let tx_hash = target_tx.inner.tx_hash();

    let (_rpc_handle, rpc_url) = serve(target_tx, |module| {
        module
            .register_method("eth_getTransactionByHash", |_params, tx, _| {
                Ok::<_, jsonrpsee::types::ErrorObjectOwned>(tx.clone())
            })
            .unwrap();
    })
    .await;

    let rpc_client = Arc::new(
        RpcClient::new_with_config(
            &[rpc_url.as_str()],
            &[rpc_url.as_str()],
            RpcClientConfig::trace_server(),
            None,
        )
        .unwrap(),
    );
    let block_cache = Arc::new(BlockDataCache::new(64 * 1024 * 1024));
    block_cache.insert(block_hash, Arc::new(data));
    let provider = Arc::new(DataProvider::new(
        rpc_client,
        None,
        Some(block_cache),
        noop_contract_cache(),
        WitnessFetchConfig::with_defaults(DEFAULT_WITNESS_TIMEOUT_SECS),
        Duration::from_secs(5),
        1024,
    ));
    let response_cache = ResponseCache::new(ResponseCacheConfig::new(1_000_000, 100));
    let limiter = AdmissionLimiter::new(1, 8, 1);
    let trace_pool = TracePool::new(1, TraceLimits::default()).unwrap();
    let ctx = RpcContext::new(
        provider,
        Arc::new(chain_spec),
        Some(response_cache.clone()),
        Some(Arc::clone(&limiter)),
        trace_pool,
        usize::MAX,
    );

    let call_opts = Some(GethDebugTracingOptions {
        tracer: Some(GethDebugTracerType::BuiltInTracer(GethDebugBuiltInTracerType::CallTracer)),
        ..Default::default()
    });

    let first = ctx
        .trace_transaction(tx_hash, call_opts.clone())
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
        .trace_transaction(tx_hash, call_opts)
        .await
        .expect("cached tx trace must succeed without an execution permit");
    assert!(second.shares_bytes_with(&first));
    assert_eq!(response_cache.stats().hits, 1);
}

/// Custom JS tracers are rejected early at the RPC boundary with `-32602` before any
/// upstream fetch or blocking trace execution.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn custom_js_tracer_is_rejected_before_fetch() {
    let js_opts: GethDebugTracingOptions = serde_json::from_value(serde_json::json!({
        "tracer": "{ result: function() { return {}; }, fault: function() {} }"
    }))
    .unwrap();

    let err = classify_and_gate(METHOD_DEBUG_TRACE_BLOCK_BY_HASH, &js_opts).unwrap_err();
    assert_eq!(err.code(), jsonrpsee::types::error::INVALID_PARAMS_CODE);
    assert!(err.message().contains("unsupported tracer: js_tracer"), "got: {}", err.message());

    // End-to-end against a hanging upstream: must fail immediately with -32602.
    let ctx = test_context(None, None, ChainSpec::default());
    let started = Instant::now();
    let err = ctx
        .trace_block_by_hash(B256::from([0x55; 32]), Some(js_opts.clone()))
        .await
        .expect_err("JS tracer must be rejected on traceBlockByHash");
    assert_eq!(err.code(), jsonrpsee::types::error::INVALID_PARAMS_CODE);
    assert!(started.elapsed() < Duration::from_secs(1));

    let err = ctx
        .trace_transaction(B256::from([0x66; 32]), Some(js_opts))
        .await
        .expect_err("JS tracer must be rejected on traceTransaction");
    assert_eq!(err.code(), jsonrpsee::types::error::INVALID_PARAMS_CODE);
}

/// Per-request `timeout` in `GethDebugTracingOptions` is validated up front and clamped to
/// the server's configured trace timeout ceiling so clients cannot extend it.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn client_trace_timeout_is_validated_and_clamped_to_server_max() {
    use alloy_rpc_types_trace::geth::{GethDebugBuiltInTracerType, GethDebugTracerType};

    use crate::{
        block_data_cache::BlockDataCache,
        tracing_executor::{
            TraceLimits,
            tests::{cheap_loop_bytecode, synthetic_block_with_bytecode},
        },
    };

    // Invalid timeout is rejected at the gate with -32602.
    let bad_opts = GethDebugTracingOptions {
        timeout: Some("not-a-duration".to_string()),
        ..Default::default()
    };
    let err = classify_and_gate(METHOD_DEBUG_TRACE_BLOCK_BY_HASH, &bad_opts).unwrap_err();
    assert_eq!(err.code(), jsonrpsee::types::error::INVALID_PARAMS_CODE);

    // Server max is 40ms; client asking for 10m must still abort at ~40ms.
    let (chain_spec, data) =
        synthetic_block_with_bytecode(cheap_loop_bytecode(100_000_000), 10_000_000_000);
    let hash = data.block.header.hash;
    let block_cache = Arc::new(BlockDataCache::new(64 * 1024 * 1024));
    block_cache.insert(hash, Arc::new(data));

    let mut ctx = test_context(Some(block_cache), None, chain_spec);
    ctx.trace_pool = TracePool::new(
        1,
        TraceLimits { timeout: Duration::from_millis(40), ..TraceLimits::default() },
    )
    .unwrap();

    let long_client_timeout = Some(GethDebugTracingOptions {
        tracer: Some(GethDebugTracerType::BuiltInTracer(GethDebugBuiltInTracerType::CallTracer)),
        timeout: Some("10m".to_string()),
        ..Default::default()
    });
    let started = Instant::now();
    let err = ctx
        .trace_block_by_hash(hash, long_client_timeout)
        .await
        .expect_err("client timeout above server max must be clamped");
    assert!(err.message().contains("timed out"), "got: {}", err.message());
    assert!(
        started.elapsed() < Duration::from_secs(2),
        "clamped timeout must abort promptly, elapsed {:?}",
        started.elapsed()
    );

    // Client timeout shorter than server max (20ms vs 5s) takes effect.
    ctx.trace_pool = TracePool::new(
        1,
        TraceLimits { timeout: Duration::from_secs(5), ..TraceLimits::default() },
    )
    .unwrap();
    let short_client_timeout = Some(GethDebugTracingOptions {
        tracer: Some(GethDebugTracerType::BuiltInTracer(GethDebugBuiltInTracerType::CallTracer)),
        timeout: Some("20ms".to_string()),
        ..Default::default()
    });
    let started = Instant::now();
    let err = ctx
        .trace_block_by_hash(hash, short_client_timeout)
        .await
        .expect_err("shorter client timeout must abort early");
    assert!(err.message().contains("timed out"), "got: {}", err.message());
    assert!(
        started.elapsed() < Duration::from_secs(2),
        "shorter client timeout must abort promptly, elapsed {:?}",
        started.elapsed()
    );
}

/// Invalid `muxTracer` sub-tracers (JS sub-tracer keys, nested `muxTracer`, or unsupported
/// sub-tracers) are rejected early at the RPC boundary with `-32602` before any upstream fetch.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn mux_tracer_with_invalid_sub_tracers_is_rejected_before_fetch() {
    let ctx = test_context(None, None, ChainSpec::default());
    let cases = [
        serde_json::json!({"tracer": "muxTracer", "tracerConfig": {"{fault: () => {}}": {}}}),
        serde_json::json!({"tracer": "muxTracer", "tracerConfig": {"muxTracer": {"callTracer": {}}}}),
        serde_json::json!({"tracer": "muxTracer", "tracerConfig": {"erc7562Tracer": {}}}),
    ];

    for raw in cases {
        let opts: GethDebugTracingOptions = serde_json::from_value(raw).unwrap();
        let started = Instant::now();
        let err = ctx
            .trace_block_by_hash(B256::from([0x55; 32]), Some(opts.clone()))
            .await
            .expect_err("invalid muxTracer config must be rejected before fetch");
        assert_eq!(err.code(), jsonrpsee::types::error::INVALID_PARAMS_CODE);
        assert!(started.elapsed() < Duration::from_secs(1));

        let err = ctx
            .trace_transaction(B256::from([0x66; 32]), Some(opts))
            .await
            .expect_err("invalid muxTracer config must be rejected on traceTransaction");
        assert_eq!(err.code(), jsonrpsee::types::error::INVALID_PARAMS_CODE);
    }
}

/// A failing single-flight `debug_traceTransaction` (e.g., aborting on a call-frame cap) still
/// attributes the blocking worker's CPU nanoseconds back to the request task's off-thread CPU
/// sink.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn single_flight_trace_failure_preserves_off_thread_cpu_attribution() {
    use alloy_rpc_types_eth::BlockTransactions;
    use alloy_rpc_types_trace::geth::{GethDebugBuiltInTracerType, GethDebugTracerType};
    use op_alloy_network::TransactionResponse;
    use stateless_common::{RpcClient, RpcClientConfig};
    use stateless_test_utils::mock_rpc::serve;

    use crate::{
        block_data_cache::BlockDataCache,
        data_provider::{
            DEFAULT_WITNESS_TIMEOUT_SECS, WitnessFetchConfig, test_support::noop_contract_cache,
        },
        tracing_executor::{
            TraceLimits,
            tests::{synthetic_block_with_bytecode, wide_calls_bytecode},
        },
    };

    let (chain_spec, data) = synthetic_block_with_bytecode(wide_calls_bytecode(200), 5_000_000);
    let block_hash = data.block.header.hash;
    let BlockTransactions::Full(ref txs) = data.block.transactions else {
        panic!("expected full transactions");
    };
    let target_idx = txs.len() - 1;
    let mut target_tx = txs[target_idx].clone();
    target_tx.transaction_index = Some(target_idx as u64);
    let tx_hash = target_tx.inner.tx_hash();

    let (_rpc_handle, rpc_url) = serve(target_tx, |module| {
        module
            .register_method("eth_getTransactionByHash", |_params, tx, _| {
                Ok::<_, jsonrpsee::types::ErrorObjectOwned>(tx.clone())
            })
            .unwrap();
    })
    .await;

    let rpc_client = Arc::new(
        RpcClient::new_with_config(
            &[rpc_url.as_str()],
            &[rpc_url.as_str()],
            RpcClientConfig::trace_server(),
            None,
        )
        .unwrap(),
    );
    let block_cache = Arc::new(BlockDataCache::new(64 * 1024 * 1024));
    block_cache.insert(block_hash, Arc::new(data));
    let provider = Arc::new(DataProvider::new(
        rpc_client,
        None,
        Some(block_cache),
        noop_contract_cache(),
        WitnessFetchConfig::with_defaults(DEFAULT_WITNESS_TIMEOUT_SECS),
        Duration::from_secs(5),
        1024,
    ));
    let trace_pool =
        TracePool::new(1, TraceLimits { max_call_frames: 20, ..TraceLimits::default() }).unwrap();
    let ctx = RpcContext::new(provider, Arc::new(chain_spec), None, None, trace_pool, usize::MAX);

    let call_opts = Some(GethDebugTracingOptions {
        tracer: Some(GethDebugTracerType::BuiltInTracer(GethDebugBuiltInTracerType::CallTracer)),
        ..Default::default()
    });
    let cpu_sink = Arc::new(AtomicU64::new(0));
    let err = crate::middleware::timing::scope_off_thread_cpu(
        Arc::clone(&cpu_sink),
        ctx.trace_transaction(tx_hash, call_opts),
    )
    .await
    .expect_err("tight call-frame cap must abort the single-flight tx trace");
    assert!(err.message().contains("call frame limit"), "got: {}", err.message());
    assert!(
        cpu_sink.load(Ordering::Relaxed) > 0,
        "failing single-flight trace must still attribute worker CPU nanoseconds"
    );
}
