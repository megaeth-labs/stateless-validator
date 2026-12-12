//! Prometheus metrics for `debug-trace-server` (exact metric names, labels, and buckets preserved).
use std::{net::SocketAddr, thread, time::Duration};

use eyre::{Result, eyre};
use metrics::{Counter, Gauge, counter, gauge, histogram};
pub use stateless_common::{
    DEFAULT_METRICS_PORT,
    metrics::{BYTE_BUCKETS, REORG_DEPTH_BUCKETS, install_prometheus_exporter},
};
use tikv_jemalloc_ctl::{Access, Mib, epoch, epoch_mib, stats};
use tracing::{debug, warn};
pub const TIMED_PREFIX: &str = "timed_";
pub const METHOD_DEBUG_TRACE_BLOCK_BY_NUMBER: &str = "debug_traceBlockByNumber";
pub const METHOD_DEBUG_TRACE_BLOCK_BY_HASH: &str = "debug_traceBlockByHash";
pub const METHOD_DEBUG_TRACE_TRANSACTION: &str = "debug_traceTransaction";
pub const METHOD_DEBUG_GET_CACHE_STATUS: &str = "debug_getCacheStatus";
pub const METHOD_TRACE_BLOCK: &str = "trace_block";
pub const METHOD_TRACE_TRANSACTION: &str = "trace_transaction";
pub const TIMED_METHOD_DEBUG_GET_CACHE_STATUS: &str = "timed_debug_getCacheStatus";
pub const CACHE_TYPE_DEBUG_TRACE: &str = "debug_trace_block";
pub const CACHE_TYPE_TRACE: &str = "trace_block";
pub const CACHE_TYPE_BLOCK_DATA: &str = "block_data";
pub const UNKNOWN_METHOD: &str = "unknown";
pub const GATE_EXEMPT_METHODS: &[&str] = &[METHOD_DEBUG_GET_CACHE_STATUS];
pub const TIMED_METHOD_ALIASES: &[(&str, &str)] = &[
    ("timed_debug_traceBlockByNumber", METHOD_DEBUG_TRACE_BLOCK_BY_NUMBER),
    ("timed_debug_traceBlockByHash", METHOD_DEBUG_TRACE_BLOCK_BY_HASH),
    ("timed_debug_traceTransaction", METHOD_DEBUG_TRACE_TRANSACTION),
    (TIMED_METHOD_DEBUG_GET_CACHE_STATUS, METHOD_DEBUG_GET_CACHE_STATUS),
    ("timed_trace_block", METHOD_TRACE_BLOCK),
    ("timed_trace_transaction", METHOD_TRACE_TRANSACTION),
];
pub const ALL_METHODS: &[&str] = &[
    METHOD_DEBUG_TRACE_BLOCK_BY_NUMBER,
    METHOD_DEBUG_TRACE_BLOCK_BY_HASH,
    METHOD_DEBUG_TRACE_TRANSACTION,
    METHOD_DEBUG_GET_CACHE_STATUS,
    METHOD_TRACE_BLOCK,
    METHOD_TRACE_TRANSACTION,
];
pub const REQUEST_SHAPES: &[&str] = &[
    "default",
    "call_tracer",
    "prestate_tracer",
    "four_byte_tracer",
    "noop_tracer",
    "flat_call_tracer",
    "struct_logger_config",
    "js_tracer",
    "mux_tracer",
    "erc7562_tracer",
    "rejected",
];
pub fn is_gated(m: &'static str) -> bool {
    ALL_METHODS.contains(&m) && !GATE_EXEMPT_METHODS.contains(&m)
}
pub fn gated_methods() -> impl Iterator<Item = &'static str> {
    ALL_METHODS.iter().copied().filter(|&m| is_gated(m))
}
pub fn resolve_method(m: &str) -> &'static str {
    ALL_METHODS.iter().find(|&&x| x == m).copied().unwrap_or(UNKNOWN_METHOD)
}
pub fn is_registered(m: &str) -> bool {
    method_label(m) != UNKNOWN_METHOD
}
pub fn strip_timed_prefix(m: &str) -> &str {
    m.strip_prefix(TIMED_PREFIX).unwrap_or(m)
}
pub fn method_label(m: &str) -> &'static str {
    resolve_method(strip_timed_prefix(m))
}
macro_rules! error_reasons {
    ($($v:ident => $s:literal),* $(,)?) => {
        #[derive(Clone, Copy, Debug, PartialEq, Eq)]
        pub enum ErrorReason { $($v),* }
        impl ErrorReason {
            pub const ALL: &'static [Self] = &[$(Self::$v),*];
            pub const fn as_str(self) -> &'static str { match self { $(Self::$v => $s),* } }
        }
    };
}
error_reasons! {
    DeadlineWitness => "deadline_witness", DeadlineBlock => "deadline_block", NotFound => "not_found",
    InvalidParams => "invalid_params", TraceFailed => "trace_failed", Internal => "internal",
    Rejected => "rejected", Overloaded => "overloaded", Unattributed => "unattributed",
}
#[derive(Clone)]
pub struct CacheMetrics {
    hits: Counter,
    misses: Counter,
    entries: Gauge,
    bytes: Gauge,
    rejects: Counter,
}
impl CacheMetrics {
    pub fn new_for_cache(t: &'static str) -> Self {
        Self {
            hits: counter!("debug_trace.cache_hits_total", "type" => t),
            misses: counter!("debug_trace.cache_misses_total", "type" => t),
            entries: gauge!("debug_trace.cache_entries", "type" => t),
            bytes: gauge!("debug_trace.cache_bytes", "type" => t),
            rejects: counter!("debug_trace.cache_admission_rejects_total", "type" => t),
        }
    }
    pub fn record_hit(&self) {
        self.hits.increment(1);
    }
    pub fn record_miss(&self) {
        self.misses.increment(1);
    }
    pub fn record_admission_reject(&self) {
        self.rejects.increment(1);
    }
    pub fn set_size(&self, e: usize, b: usize) {
        self.entries.set(e as f64);
        self.bytes.set(b as f64);
    }
}
#[derive(Debug, Clone)]
pub struct CacheStats {
    pub entry_count: u64,
    pub total_bytes: u64,
    pub hits: u64,
    pub misses: u64,
}
impl CacheStats {
    pub fn hit_rate(&self) -> f64 {
        let tot = self.hits + self.misses;
        if tot == 0 { 0.0 } else { (self.hits as f64 / tot as f64) * 100.0 }
    }
}
pub fn record_request_shape(m: &'static str, s: &'static str) {
    counter!("debug_trace_request_shape_total", "method" => m, "shape" => s).increment(1);
}
pub fn record_rpc_request(method: &str, dur: f64) {
    let m = method_label(method);
    counter!("debug_trace.rpc_requests_total", "method" => m).increment(1);
    histogram!("debug_trace.request_duration_seconds", "method" => m).record(dur);
}
pub fn record_rpc_error(method: &str, r: ErrorReason) {
    let _ = ERROR_SELF_REPORTED.try_with(|f| f.set(true));
    counter!("debug_trace_rpc_errors_total", "method" => method_label(method), "reason" => r.as_str()).increment(1);
}
pub fn record_framework_rejection(m: &'static str) {
    record_request_shape(m, "rejected");
    record_rpc_error(m, ErrorReason::Rejected);
}
pub fn record_admission_shed(m: &'static str) {
    record_request_shape(m, "shed");
    record_rpc_error(m, ErrorReason::Overloaded);
}
tokio::task_local! { static ERROR_SELF_REPORTED: std::cell::Cell<bool>; }
pub async fn track_handler_errors<F: Future>(fut: F) -> (F::Output, bool) {
    ERROR_SELF_REPORTED
        .scope(std::cell::Cell::new(false), async move {
            (fut.await, ERROR_SELF_REPORTED.with(|r| r.get()))
        })
        .await
}
struct AllocatorSampler {
    epoch: epoch_mib,
    stats: [(Gauge, Mib<[usize; 2]>); 6],
}
impl AllocatorSampler {
    fn new() -> tikv_jemalloc_ctl::Result<Self> {
        Ok(Self {
            epoch: epoch::mib()?,
            stats: [
                (gauge!("debug_trace.jemalloc_allocated_bytes"), stats::allocated::mib()?.0),
                (gauge!("debug_trace.jemalloc_active_bytes"), stats::active::mib()?.0),
                (gauge!("debug_trace.jemalloc_metadata_bytes"), stats::metadata::mib()?.0),
                (gauge!("debug_trace.jemalloc_resident_bytes"), stats::resident::mib()?.0),
                (gauge!("debug_trace.jemalloc_mapped_bytes"), stats::mapped::mib()?.0),
                (gauge!("debug_trace.jemalloc_retained_bytes"), stats::retained::mib()?.0),
            ],
        })
    }
    fn sample(&self) -> tikv_jemalloc_ctl::Result<()> {
        self.epoch.advance()?;
        for (g, mib) in &self.stats {
            g.set(Access::<usize>::read(mib)? as f64);
        }
        Ok(())
    }
}
fn spawn_allocator_stats() -> Result<()> {
    let sampler = match AllocatorSampler::new().and_then(|s| s.sample().map(|()| s)) {
        Ok(s) => s,
        Err(error) => {
            warn!(%error, "jemalloc statistics unavailable; allocator metrics disabled");
            return Ok(());
        }
    };
    thread::Builder::new()
        .name("jemalloc-stats".into())
        .spawn(move || {
            loop {
                thread::sleep(Duration::from_secs(10));
                if let Err(error) = sampler.sample() {
                    debug!(%error, "Failed to sample jemalloc stats");
                }
            }
        })
        .map_err(|e| eyre!("failed to spawn jemalloc stats thread: {e}"))?;
    Ok(())
}
const TX_COUNT_BUCKETS: &[f64] = &[1.0, 2.0, 5.0, 10.0, 25.0, 50.0, 100.0, 200.0, 500.0];
const BUCKET_SPECS: &[(&str, &[f64])] = &[
    ("debug_trace_evm_block_tx_count", TX_COUNT_BUCKETS),
    ("debug_trace_batch_size", TX_COUNT_BUCKETS),
    ("debug_trace_block_distance_from_tip", &[0.0, 1.0, 5.0, 10.0, 50.0, 100.0, 500.0, 1000.0]),
    ("debug_trace_reorg_depth", REORG_DEPTH_BUCKETS),
    ("debug_trace_witness_bytes", BYTE_BUCKETS),
    (
        "debug_trace_body_cpu_time_seconds",
        &[0.001, 0.005, 0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1.0, 2.5],
    ),
    (
        "debug_trace_admission_permit_wait_seconds",
        &[0.0005, 0.001, 0.005, 0.01, 0.05, 0.1, 0.25, 0.5, 1.0, 2.5, 5.0, 10.0],
    ),
];
fn pre_register_all_metrics() {
    for &m in ALL_METHODS {
        counter!("debug_trace.rpc_requests_total", "method" => m).increment(0);
        let _ = histogram!("debug_trace.request_duration_seconds", "method" => m);
    }
    for m in ALL_METHODS.iter().copied().chain([UNKNOWN_METHOD]) {
        counter!("debug_trace_requests_cancelled_total", "method" => m).increment(0);
        for r in ErrorReason::ALL {
            counter!("debug_trace_rpc_errors_total", "method" => m, "reason" => r.as_str())
                .increment(0);
        }
    }
    for r in [ErrorReason::DeadlineWitness, ErrorReason::DeadlineBlock, ErrorReason::NotFound] {
        counter!("debug_trace_null_results_total", "method" => METHOD_TRACE_TRANSACTION, "reason" => r.as_str()).increment(0);
    }
    let _ = (
        gauge!("debug_trace.inflight_requests", "scope" => "global"),
        histogram!("debug_trace.cpu_time_seconds"),
        histogram!("debug_trace.batch_size"),
        histogram!("debug_trace_r2_witness_queue_wait_seconds"),
        histogram!("debug_trace_admission_permit_wait_seconds"),
    );
    gauge!("debug_trace_admission_heavy_executing").set(0.0);
    counter!("debug_trace_r2_witness_retries_total").increment(0);
    for e in ["identity", "gzip", "zstd"] {
        let _ = histogram!("debug_trace.body_cpu_time_seconds", "encoding" => e);
        counter!("debug_trace.wire_bytes_total", "encoding" => e).increment(0);
    }
    for c in [CACHE_TYPE_DEBUG_TRACE, CACHE_TYPE_TRACE, CACHE_TYPE_BLOCK_DATA] {
        let _ = CacheMetrics::new_for_cache(c);
    }
    for m in gated_methods() {
        for n in [
            "debug_trace.response_size_bytes",
            "debug_trace.evm_execution_seconds",
            "debug_trace.evm_block_tx_count",
        ] {
            let _ = histogram!(n, "method" => m);
        }
        for n in ["debug_trace.admission_in_flight", "debug_trace.admission_executing"] {
            let _ = gauge!(n, "method" => m);
        }
        for n in ["debug_trace.block_data_evictions_total", "debug_trace_response_oversized_total"]
        {
            counter!(n, "method" => m).increment(0);
        }
        counter!("debug_trace_request_shape_total", "method" => m, "shape" => "shed").increment(0);
    }
    let ws = ["witness_generator", "witness_historical", "witness_r2", "witness_r2_frontier"];
    for s in ["cache", "memory", "db"].into_iter().chain(ws) {
        counter!("debug_trace.block_data_fetches_total", "source" => s).increment(0);
    }
    for &k in stateless_common::R2WitnessError::KINDS {
        counter!("debug_trace_r2_witness_errors_total", "kind" => k).increment(0);
    }
    for ev in ["new", "coalesced", "bypassed"] {
        counter!("debug_trace.single_flight_total", "type" => ev).increment(0);
    }
    for m in ["eth_getHeaderByHash", "eth_getBlockByHash", "mega_getWitness", "eth_getCodeByHash"] {
        counter!("debug_trace_upstream_deadline_exceeded_total", "method" => m).increment(0);
        let _ = histogram!("debug_trace_upstream_permit_wait_seconds", "method" => m);
    }
    for (ms, ss) in [
        (&ALL_METHODS[..3], REQUEST_SHAPES),
        (&ALL_METHODS[3..], &["default", "rejected"][..]),
        (&[UNKNOWN_METHOD][..], &["rejected"][..]),
    ] {
        for &m in ms {
            for &s in ss {
                counter!("debug_trace_request_shape_total", "method" => m, "shape" => s)
                    .increment(0);
            }
        }
    }
    for (src, outs) in [
        ("db", &["ok", "miss", "error"][..]),
        ("memo", &["ok", "miss"][..]),
        ("upstream", &["ok", "error"][..]),
        ("tip_seed", &["ok", "error"][..]),
        ("tag", &["ok", "error"][..]),
    ] {
        for &out in outs {
            counter!("debug_trace_canonical_hash_resolution_total", "source" => src, "outcome" => out).increment(0);
        }
    }
    for s in ws {
        for n in ["debug_trace.witness_requests_total", "debug_trace.witness_errors_total"] {
            counter!(n, "source" => s).increment(0);
        }
        for n in ["debug_trace.witness_duration_seconds", "debug_trace.witness_bytes"] {
            let _ = histogram!(n, "source" => s);
        }
    }
    for n in [
        "debug_trace.reorg_depth",
        "debug_trace.db_read_duration_seconds",
        "debug_trace.block_distance_from_tip",
    ] {
        let _ = histogram!(n, "scope" => "chain_sync");
    }
    for n in [
        "debug_trace.db_earliest_block",
        "debug_trace.db_body_earliest_block",
        "debug_trace.db_latest_block",
        "debug_trace.db_size_bytes",
        "debug_trace.local_chain_height",
    ] {
        let _ = gauge!(n, "scope" => "chain_sync");
    }
}
pub fn init_metrics(addr: SocketAddr) -> Result<()> {
    install_prometheus_exporter(addr, BUCKET_SPECS)?;
    pre_register_all_metrics();
    spawn_allocator_stats()
}
fn upstream_label_for(m: stateless_common::metrics::RpcMethod) -> &'static str {
    use stateless_common::metrics::RpcMethod;
    match m {
        RpcMethod::EthGetHeader => "eth_getHeaderByHash",
        RpcMethod::EthGetBlock => "eth_getBlockByHash",
        RpcMethod::MegaGetBlockWitness => "mega_getWitness",
        RpcMethod::EthGetCodeByHash => "eth_getCodeByHash",
        other => other.as_str(),
    }
}
#[derive(Default)]
pub struct TraceRpcMetrics;
impl stateless_common::R2Metrics for TraceRpcMetrics {
    fn on_target(&self, t: &'static str) {
        gauge!("debug_trace_r2_target_info", "target" => t).set(1.0);
    }
    fn on_connections(&self, c: usize) {
        gauge!("debug_trace_r2_connections").set(c as f64);
    }
    fn on_negotiated_version(&self, v: &'static str) {
        gauge!("debug_trace_r2_negotiated_http_version_info", "version" => v).set(1.0);
    }
}
impl stateless_common::RpcMetrics for TraceRpcMetrics {
    fn on_rpc_attempt(
        &self,
        m: stateless_common::metrics::RpcMethod,
        provider: &str,
        out: stateless_common::metrics::RpcAttemptOutcome,
        dur: f64,
    ) {
        let (m, out) = (upstream_label_for(m), out.as_str());
        counter!("debug_trace_upstream_requests_total", "method" => m, "provider" => provider.to_owned(), "outcome" => out).increment(1);
        histogram!("debug_trace_upstream_duration_seconds", "method" => m, "provider" => provider.to_owned(), "outcome" => out).record(dur);
    }
    fn on_rpc_permit_wait(&self, m: stateless_common::metrics::RpcMethod, s: f64) {
        histogram!("debug_trace_upstream_permit_wait_seconds", "method" => upstream_label_for(m))
            .record(s);
    }
    fn on_rpc_deadline_exceeded(&self, m: stateless_common::metrics::RpcMethod, _: f64) {
        counter!("debug_trace_upstream_deadline_exceeded_total", "method" => upstream_label_for(m))
            .increment(1);
    }
    fn on_witness_fetch(&self, _: stateless_common::witness_size::WitnessSizeBreakdown) {}
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn method_helpers_and_allocator_metrics() {
        assert_eq!(
            strip_timed_prefix("timed_debug_traceBlockByNumber"),
            "debug_traceBlockByNumber"
        );
        assert_eq!(
            (resolve_method("trace_block"), resolve_method("nope")),
            ("trace_block", "unknown")
        );
        for &(a, o) in TIMED_METHOD_ALIASES {
            assert!(a.starts_with(TIMED_PREFIX) && strip_timed_prefix(a) == o);
        }
        let rec = metrics_util::debugging::DebuggingRecorder::new();
        let snap = rec.snapshotter();
        metrics::with_local_recorder(&rec, || AllocatorSampler::new().unwrap().sample().unwrap());
        let gs: std::collections::HashMap<_, _> = snap
            .snapshot()
            .into_vec()
            .into_iter()
            .filter_map(|(k, _, _, v)| match v {
                metrics_util::debugging::DebugValue::Gauge(g) => {
                    Some((k.key().name().to_owned(), g.into_inner()))
                }
                _ => None,
            })
            .collect();
        for s in ["allocated", "active", "metadata", "resident", "mapped"] {
            assert!(gs[&format!("debug_trace.jemalloc_{s}_bytes")] > 0.0);
        }
        assert!(gs.contains_key("debug_trace.jemalloc_retained_bytes"));
    }
}
