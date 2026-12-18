//! Responses for blocks with a keyless deployment, whose trace includes the frames of the
//! constructor's sandbox.

use alloy_rpc_types_trace::geth::{GethTrace, TraceResult};

use super::*;
use crate::data_provider::test_support::{keyless_deployments, keyless_fixture};

/// Bytes of the keyless fixture's `callTracer` block trace: in full, and without the frames of
/// the deployment's constructor.
fn keyless_trace_sizes(spec: &ChainSpec, data: &BlockData, tx_index: usize) -> (usize, usize) {
    let mut traces = crate::tracing_executor::trace_block(
        spec,
        &data.block,
        &data.witness,
        &data.contracts,
        call_tracer(),
        TraceExecutionContext::new(TraceLimits::default()),
    )
    .expect("replay fixture block");
    let full = RawJson::try_new(&traces).expect("serialize").byte_len();
    let TraceResult::Success { result: GethTrace::CallTracer(frame), .. } = &mut traces[tx_index]
    else {
        panic!("expected the keyless call frame");
    };
    frame.calls.clear();
    (full, RawJson::try_new(&traces).expect("serialize").byte_len())
}

/// The constructor of a keyless deployment is part of the response it is measured and cached
/// as: a cap that fits everything but its frames refuses the trace and caches nothing.
#[tokio::test]
async fn keyless_constructor_counts_toward_the_response_limit() {
    let (spec, data, tx_index) = keyless_fixture();
    let (full, without_constructor) = keyless_trace_sizes(&spec, &data, tx_index);
    let variant = RequestShape::classify(&call_tracer()).cache_variant().expect("cacheable");
    let responses = ResponseCache::new(ResponseCacheConfig::default());
    let (mut ctx, hash, blocks) =
        cached_ctx(spec, data, TraceLimits::default(), Some(responses.clone()));

    ctx.max_response_size = without_constructor;
    let Err(err) = ctx.trace_block_by_hash(hash, Some(call_tracer())).await else {
        panic!("the constructor exceeds the response limit");
    };
    assert_eq!(err.code(), jsonrpsee::types::error::OVERSIZED_RESPONSE_CODE);
    assert!(err.message().contains("exceeds"), "{err}");
    let data: String = serde_json::from_str(err.data().expect("structured data").get()).unwrap();
    assert_eq!(data, format!("Exceeded max limit of {without_constructor} bytes"));
    assert!(responses.get(CachedResource::DebugTraceBlock, hash, variant).is_none());
    assert!(blocks.get(&hash).is_some());

    ctx.max_response_size = full;
    let response =
        ctx.trace_block_by_hash(hash, Some(call_tracer())).await.expect("the trace fits");
    assert_eq!(response.byte_len(), full);
    let cached = responses.get(CachedResource::DebugTraceBlock, hash, variant).expect("cached");
    assert!(response.shares_bytes_with(&cached));
}

/// A trace aborted while the constructor runs is refused with the abort, not answered with the
/// failed deployment the halt leaves behind, and caches nothing.
#[tokio::test]
async fn trace_aborted_inside_a_keyless_sandbox_is_refused_and_not_cached() {
    let (spec, data) = keyless_deployments(1);
    let variant = RequestShape::classify(&call_tracer()).cache_variant().expect("cacheable");
    let responses = ResponseCache::new(ResponseCacheConfig::default());
    let frames = |max_call_frames| TraceLimits { max_call_frames, ..TraceLimits::default() };
    let (mut ctx, hash, blocks) = cached_ctx(spec, data, frames(1), Some(responses.clone()));

    let Err(err) = ctx.trace_block_by_hash(hash, Some(call_tracer())).await else {
        panic!("the constructor is a second frame");
    };
    assert_eq!(err.code(), ERROR_CODE_INTERNAL);
    assert!(err.message().contains("trace exceeded call frame limit (1)"), "{err}");
    assert!(responses.get(CachedResource::DebugTraceBlock, hash, variant).is_none());
    assert!(blocks.get(&hash).is_some());

    ctx.trace_pool = TracePool::new(1, frames(2)).unwrap();
    ctx.trace_block_by_hash(hash, Some(call_tracer())).await.expect("within the limit");
    assert!(responses.get(CachedResource::DebugTraceBlock, hash, variant).is_some());
}
