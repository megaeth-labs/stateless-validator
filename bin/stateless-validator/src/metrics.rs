//! Prometheus metrics for the stateless validator.
use std::{
    borrow::Cow,
    net::SocketAddr,
    sync::atomic::{AtomicU64, Ordering},
};

use eyre::Result;
use metrics::{counter, describe_counter, describe_gauge, describe_histogram, gauge, histogram};
pub use stateless_common::{
    DEFAULT_METRICS_PORT, R2Metrics, WitnessSizeBreakdown,
    metrics::{
        BYTE_BUCKETS, REORG_DEPTH_BUCKETS, RpcAttemptOutcome, RpcMethod, RpcMetrics,
        install_prometheus_exporter,
    },
};
use stateless_core::executor::ValidationStats;
use tracing::info;

use crate::r2_witness::R2WitnessError;
macro_rules! define_metrics {
    (
        histograms { $($hn:ident => ($hs:literal, $hd:literal)),* $(,)? }
        counters { $($cn:ident => ($cs:literal, $cd:literal)),* $(,)? }
        gauges { $($gn:ident => ($gs:literal, $gd:literal)),* $(,)? }
    ) => {
        pub mod names {
            $(pub const $hn: &str = concat!("stateless_validator_", $hs);)*
            $(pub const $cn: &str = concat!("stateless_validator_", $cs);)*
            $(pub const $gn: &str = concat!("stateless_validator_", $gs);)*
        }
        fn register_descriptions() {
            $(describe_histogram!(names::$hn, $hd);)*
            $(describe_counter!(names::$cn, $cd);)*
            $(describe_gauge!(names::$gn, $gd);)*
        }
    };
}
define_metrics! {
    histograms {
        BLOCK_VALIDATION_TIME => ("block_validation_time_seconds", "Block validation time (s)"),
        WITNESS_VERIFICATION_TIME => ("witness_verification_time_seconds", "Witness verification time (s)"),
        BLOCK_REPLAY_TIME => ("block_replay_time_seconds", "EVM execution time (s)"),
        SALT_UPDATE_TIME => ("salt_update_time_seconds", "SALT update time (s)"),
        BLOCK_STATE_READS => ("block_state_reads", "Plain kvs reads per block"),
        BLOCK_STATE_WRITES => ("block_state_writes", "Plain kvs writes per block"),
        REORG_DEPTH => ("reorg_depth", "Reorg depth"),
        BLOCK_FETCH_TIME => ("block_fetch_time_seconds", "Block fetch time (s)"),
        CODE_FETCH_TIME => ("code_fetch_time_seconds", "Code fetch time (s)"),
        WITNESS_FETCH_RPC_TIME => ("witness_fetch_rpc_time_seconds", "Witness RPC fetch time (s)"),
        WITNESS_FETCH_R2_TIME => ("witness_fetch_r2_time_seconds", "R2 witness fetch+decode time excl. queue wait (s)"),
        SALT_WITNESS_SIZE => ("salt_witness_size_bytes", "Salt witness size (bytes)"),
        MPT_WITNESS_SIZE => ("mpt_witness_size_bytes", "MPT witness size (bytes)"),
        SALT_WITNESS_KEYS => ("salt_witness_keys", "Salt witness key count"),
        SALT_WITNESS_KVS_SIZE => ("salt_witness_kvs_size_bytes", "Salt witness KVs size (bytes)"),
    }
    counters {
        TRANSACTIONS_TOTAL => ("transactions_total", "Total transactions validated"),
        GAS_USED_TOTAL => ("gas_used_total", "Total gas used in validated blocks"),
        WORKER_TASKS_COMPLETED => ("worker_tasks_completed_total", "Tasks completed by workers"),
        WORKER_TASKS_FAILED => ("worker_tasks_failed_total", "Tasks that failed"),
        REORGS_DETECTED => ("reorgs_detected_total", "Chain reorgs detected"),
        RPC_REQUESTS_TOTAL => ("rpc_requests_total", "RPC requests made (one per logical call)"),
        RPC_ERRORS_TOTAL => ("rpc_errors_total", "RPC errors (final failures only, not retried attempts)"),
        RPC_RETRY_ATTEMPTS_TOTAL => ("rpc_retry_attempts_total", "RPC transient retry attempts"),
        RPC_DEADLINE_EXCEEDED_TOTAL => ("rpc_deadline_exceeded_total", "Logical RPC calls that exceeded deadline"),
        VALIDATED_CHAIN_REPORTS => ("validated_chain_reports_total", "mega_setValidatedChain reports by outcome"),
        R2_WITNESS_RETRY_ATTEMPTS_TOTAL => ("r2_witness_retry_attempts_total", "R2 witness GET retry attempts"),
        R2_WITNESS_ERRORS_TOTAL => ("r2_witness_errors_total", "Failed R2 witness fetches by kind"),
        R2_WITNESS_FRONTIER_MISSES_TOTAL => ("r2_witness_frontier_misses_total", "Near-tip R2 witness misses"),
        CONTRACT_CACHE_HITS => ("contract_cache_hits_total", "Contract cache hits"),
        CONTRACT_CACHE_MISSES => ("contract_cache_misses_total", "Contract cache misses"),
    }
    gauges {
        LOCAL_CHAIN_HEIGHT => ("local_chain_height", "Local chain height"),
        REMOTE_CHAIN_HEIGHT => ("remote_chain_height", "Remote chain height"),
        VALIDATION_LAG => ("validation_lag", "Blocks pending validation (remote - local)"),
        REPORTED_VALIDATED_HEIGHT => ("reported_validated_height", "Last accepted validated block height"),
        R2_NEGOTIATED_VERSION_INFO => ("r2_negotiated_http_version_info", "Negotiated HTTP version for R2 custom domain"),
        R2_TARGET_INFO => ("r2_target_info", "Configured R2 target"),
        R2_CONNECTIONS => ("r2_connections", "Configured R2 HTTP/2 connections"),
    }
}
const COUNT_BUCKETS_5K: &[f64] =
    &[1.0, 5.0, 10.0, 50.0, 100.0, 250.0, 500.0, 1000.0, 2500.0, 5000.0];
const BUCKET_SPECS: &[(&str, &[f64])] = &[
    (names::BLOCK_STATE_READS, COUNT_BUCKETS_5K),
    (names::BLOCK_STATE_WRITES, COUNT_BUCKETS_5K),
    (names::SALT_WITNESS_KEYS, &[1.0, 5.0, 10.0, 25.0, 50.0, 100.0, 200.0, 500.0]),
    (names::SALT_WITNESS_SIZE, BYTE_BUCKETS),
    (names::SALT_WITNESS_KVS_SIZE, BYTE_BUCKETS),
    (names::MPT_WITNESS_SIZE, BYTE_BUCKETS),
    (names::REORG_DEPTH, REORG_DEPTH_BUCKETS),
];
pub struct ValidatorMetrics;
impl ValidatorMetrics {
    pub fn init(addr: SocketAddr) -> Result<()> {
        use RpcMethod::*;
        install_prometheus_exporter(addr, BUCKET_SPECS)?;
        register_descriptions();
        for method in [
            EthGetCodeByHash,
            EthGetBlock,
            EthBlockNumber,
            EthGetHeader,
            MegaGetBlockWitness,
            MegaSetValidatedChain,
        ] {
            let m = method.as_str();
            for n in [
                names::RPC_REQUESTS_TOTAL,
                names::RPC_ERRORS_TOTAL,
                names::RPC_RETRY_ATTEMPTS_TOTAL,
                names::RPC_DEADLINE_EXCEEDED_TOTAL,
            ] {
                counter!(n, "method" => m).increment(0);
            }
        }
        counter!(names::R2_WITNESS_RETRY_ATTEMPTS_TOTAL).increment(0);
        counter!(names::R2_WITNESS_FRONTIER_MISSES_TOTAL).increment(0);
        for kind in R2WitnessError::KINDS {
            counter!(names::R2_WITNESS_ERRORS_TOTAL, "kind" => *kind).increment(0);
        }
        info!("Prometheus exporter listening on {}", addr);
        Ok(())
    }
}
impl RpcMetrics for ValidatorMetrics {
    fn on_rpc_attempt(&self, method: RpcMethod, _: &str, outcome: RpcAttemptOutcome, dur: f64) {
        let m = method.as_str();
        counter!(names::RPC_REQUESTS_TOTAL, "method" => m).increment(1);
        if !outcome.is_success() {
            counter!(names::RPC_ERRORS_TOTAL, "method" => m).increment(1);
        }
        match method {
            RpcMethod::EthGetCodeByHash => histogram!(names::CODE_FETCH_TIME).record(dur),
            RpcMethod::EthGetBlock => histogram!(names::BLOCK_FETCH_TIME).record(dur),
            RpcMethod::MegaGetBlockWitness => histogram!(names::WITNESS_FETCH_RPC_TIME).record(dur),
            _ => {}
        }
    }
    fn on_rpc_retry(&self, method: RpcMethod) {
        counter!(names::RPC_RETRY_ATTEMPTS_TOTAL, "method" => method.as_str()).increment(1);
    }
    fn on_rpc_deadline_exceeded(&self, method: RpcMethod, _: f64) {
        counter!(names::RPC_DEADLINE_EXCEEDED_TOTAL, "method" => method.as_str()).increment(1);
    }
    fn on_witness_fetch(&self, b: WitnessSizeBreakdown) {
        on_witness_fetch(b);
    }
}
impl R2Metrics for ValidatorMetrics {
    fn on_target(&self, t: &'static str) {
        gauge!(names::R2_TARGET_INFO, "target" => t).set(1.0);
    }
    fn on_connections(&self, c: usize) {
        gauge!(names::R2_CONNECTIONS).set(c as f64);
    }
    fn on_negotiated_version(&self, v: &'static str) {
        gauge!(names::R2_NEGOTIATED_VERSION_INFO, "version" => v).set(1.0);
    }
}
static LOCAL_HEIGHT: AtomicU64 = AtomicU64::new(0);
static REMOTE_HEIGHT: AtomicU64 = AtomicU64::new(0);
const WORKER_IDS: [&str; 64] = [
    "0", "1", "2", "3", "4", "5", "6", "7", "8", "9", "10", "11", "12", "13", "14", "15", "16",
    "17", "18", "19", "20", "21", "22", "23", "24", "25", "26", "27", "28", "29", "30", "31", "32",
    "33", "34", "35", "36", "37", "38", "39", "40", "41", "42", "43", "44", "45", "46", "47", "48",
    "49", "50", "51", "52", "53", "54", "55", "56", "57", "58", "59", "60", "61", "62", "63",
];
fn update_lag() {
    let lag =
        REMOTE_HEIGHT.load(Ordering::Relaxed).saturating_sub(LOCAL_HEIGHT.load(Ordering::Relaxed));
    gauge!(names::VALIDATION_LAG).set(lag as f64);
}
pub struct ChainMetrics;
impl ChainMetrics {
    pub fn on_validation_success(dur: f64, s: &ValidationStats, txs: u64, gas: u64) {
        histogram!(names::BLOCK_VALIDATION_TIME).record(dur);
        histogram!(names::WITNESS_VERIFICATION_TIME).record(s.witness_verification_time);
        histogram!(names::BLOCK_REPLAY_TIME).record(s.block_replay_time);
        histogram!(names::SALT_UPDATE_TIME).record(s.salt_update_time);
        counter!(names::TRANSACTIONS_TOTAL).increment(txs);
        counter!(names::GAS_USED_TOTAL).increment(gas);
        histogram!(names::BLOCK_STATE_READS).record(s.state_reads as f64);
        histogram!(names::BLOCK_STATE_WRITES).record(s.state_writes as f64);
    }
    pub fn on_worker_task_done(id: usize, ok: bool) {
        let w: Cow<'static, str> = WORKER_IDS
            .get(id)
            .map(|&s| Cow::Borrowed(s))
            .unwrap_or_else(|| Cow::Owned(id.to_string()));
        let n = if ok { names::WORKER_TASKS_COMPLETED } else { names::WORKER_TASKS_FAILED };
        counter!(n, "worker_id" => w).increment(1);
    }
    pub fn on_contract_cache_read(hits: u64, misses: u64) {
        if hits > 0 {
            counter!(names::CONTRACT_CACHE_HITS).increment(hits);
        }
        if misses > 0 {
            counter!(names::CONTRACT_CACHE_MISSES).increment(misses);
        }
    }
    pub fn set_local_height(local: u64) {
        gauge!(names::LOCAL_CHAIN_HEIGHT).set(local as f64);
        LOCAL_HEIGHT.store(local, Ordering::Relaxed);
        update_lag();
    }
    pub fn set_remote_height(remote: u64) {
        gauge!(names::REMOTE_CHAIN_HEIGHT).set(remote as f64);
        REMOTE_HEIGHT.store(remote, Ordering::Relaxed);
        update_lag();
    }
    pub fn on_reorg(depth: u64) {
        counter!(names::REORGS_DETECTED).increment(1);
        histogram!(names::REORG_DEPTH).record(depth as f64);
    }
}
fn on_witness_fetch(b: WitnessSizeBreakdown) {
    histogram!(names::SALT_WITNESS_SIZE).record(b.salt_size as f64);
    histogram!(names::SALT_WITNESS_KEYS).record(b.kvs_count as f64);
    histogram!(names::SALT_WITNESS_KVS_SIZE).record(b.salt_kvs_size as f64);
    histogram!(names::MPT_WITNESS_SIZE).record(b.mpt_size as f64);
}
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ReportOutcome {
    Accepted,
    Refused,
    Failed,
}
impl ReportOutcome {
    pub(crate) const ALL: [Self; 3] = [Self::Accepted, Self::Refused, Self::Failed];
    pub(crate) const fn as_str(self) -> &'static str {
        match self {
            Self::Accepted => "accepted",
            Self::Refused => "refused",
            Self::Failed => "failed",
        }
    }
}
pub struct ReportMetrics;
impl ReportMetrics {
    pub fn init() {
        for o in ReportOutcome::ALL {
            counter!(names::VALIDATED_CHAIN_REPORTS, "outcome" => o.as_str()).increment(0);
        }
        gauge!(names::REPORTED_VALIDATED_HEIGHT).set(0.0);
    }
    pub fn record(o: ReportOutcome, validated: u64) {
        counter!(names::VALIDATED_CHAIN_REPORTS, "outcome" => o.as_str()).increment(1);
        if o == ReportOutcome::Accepted {
            gauge!(names::REPORTED_VALIDATED_HEIGHT).set(validated as f64);
        }
    }
}
pub struct R2WitnessMetrics;
impl R2WitnessMetrics {
    pub fn on_fetch_success(dur: f64, b: WitnessSizeBreakdown) {
        histogram!(names::WITNESS_FETCH_R2_TIME).record(dur);
        on_witness_fetch(b);
    }
    pub fn on_retry() {
        counter!(names::R2_WITNESS_RETRY_ATTEMPTS_TOTAL).increment(1);
    }
    pub fn on_error(kind: &'static str) {
        counter!(names::R2_WITNESS_ERRORS_TOTAL, "kind" => kind).increment(1);
    }
    pub fn on_frontier_miss() {
        counter!(names::R2_WITNESS_FRONTIER_MISSES_TOTAL).increment(1);
    }
}
