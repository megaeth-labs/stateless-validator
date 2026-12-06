//! Prometheus metrics for the stateless validator.
//!
//! Exposes metrics at `http://0.0.0.0:<port>/metrics` for Prometheus scraping.
//! Enable via `--metrics-enabled --metrics-port 9090`.

use std::{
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

/// Metrics callback implementation for RPC client and R2 transport, plus exporter setup.
///
/// This struct implements the `RpcMetrics` and `R2Metrics` traits from `stateless-common`,
/// allowing the RPC client and R2 witness transport to report metrics through the stateless
/// validator's Prometheus metrics system.
pub struct ValidatorMetrics;

impl ValidatorMetrics {
    /// Initialize the Prometheus metrics exporter at the given address.
    pub fn init(addr: SocketAddr) -> Result<()> {
        install_prometheus_exporter(addr, BUCKET_SPECS)?;

        register_metric_descriptions();
        init_rpc_method_counters();
        init_r2_witness_counters();
        info!("Prometheus exporter listening on {}", addr);
        Ok(())
    }
}

impl RpcMetrics for ValidatorMetrics {
    fn on_rpc_attempt(
        &self,
        method: RpcMethod,
        _provider: &str,
        outcome: RpcAttemptOutcome,
        duration_secs: f64,
    ) {
        let method_str = method.as_str();
        counter!(names::RPC_REQUESTS_TOTAL, "method" => method_str).increment(1);
        if !outcome.is_success() {
            counter!(names::RPC_ERRORS_TOTAL, "method" => method_str).increment(1);
        }

        match method {
            RpcMethod::EthGetCodeByHash => {
                histogram!(names::CODE_FETCH_TIME).record(duration_secs);
            }
            RpcMethod::EthGetBlock => {
                histogram!(names::BLOCK_FETCH_TIME).record(duration_secs);
            }
            RpcMethod::MegaGetBlockWitness => {
                histogram!(names::WITNESS_FETCH_RPC_TIME).record(duration_secs);
            }
            _ => {}
        }
    }

    fn on_rpc_retry(&self, method: RpcMethod) {
        counter!(names::RPC_RETRY_ATTEMPTS_TOTAL, "method" => method.as_str()).increment(1);
    }

    fn on_rpc_deadline_exceeded(&self, method: RpcMethod, _elapsed_secs: f64) {
        counter!(names::RPC_DEADLINE_EXCEEDED_TOTAL, "method" => method.as_str()).increment(1);
    }

    fn on_witness_fetch(&self, breakdown: WitnessSizeBreakdown) {
        on_witness_fetch(breakdown);
    }
}

impl R2Metrics for ValidatorMetrics {
    /// Publishes the configured R2 target once at startup.
    ///
    /// The R2 series carry no target dimension, so during a fleet rollout — some hosts on the
    /// custom domain, some still on the S3 endpoint — a spike in `r2_witness_errors_total` cannot
    /// be attributed to either. Joining on this gauge supplies that dimension without changing the
    /// established metric contract.
    fn on_target(&self, target: &'static str) {
        gauge!(names::R2_TARGET_INFO, "target" => target).set(1.0);
    }

    /// How many HTTP/2 connections the custom-domain target spreads its GETs over.
    ///
    /// A plain value rather than an info label: it is the divisor for the per-connection stream
    /// budget, so a dashboard reads it against `--r2-max-concurrent-requests` and against the
    /// edge's limit rather than grouping by it. Published only for the custom-domain target, where
    /// one client is one connection and the count is a real property of the transport.
    fn on_connections(&self, connections: usize) {
        gauge!(names::R2_CONNECTIONS).set(connections as f64);
    }

    /// The protocol the R2 custom-domain target actually negotiated, as a constant-1 info gauge
    /// labeled `version`, published once the first response has been seen.
    ///
    /// Separate from the target gauge on purpose: that one answers "what was configured" and can be
    /// published at startup, while this one is only knowable after a request. Folding both into one
    /// gauge would mean publishing it twice with different label sets, leaving the startup series
    /// stuck at 1 forever alongside the corrected one.
    fn on_negotiated_version(&self, version: &'static str) {
        gauge!(names::R2_NEGOTIATED_VERSION_INFO, "version" => version).set(1.0);
    }
}

/// Metric name constants.
pub mod names {
    macro_rules! metric {
        ($name:ident, $suffix:expr) => {
            pub const $name: &str = concat!("stateless_validator_", $suffix);
        };
    }

    // Validation
    metric!(BLOCK_VALIDATION_TIME, "block_validation_time_seconds");
    metric!(WITNESS_VERIFICATION_TIME, "witness_verification_time_seconds");
    metric!(BLOCK_REPLAY_TIME, "block_replay_time_seconds");
    metric!(SALT_UPDATE_TIME, "salt_update_time_seconds");
    metric!(TRANSACTIONS_TOTAL, "transactions_total");
    metric!(GAS_USED_TOTAL, "gas_used_total");
    metric!(BLOCK_STATE_READS, "block_state_reads");
    metric!(BLOCK_STATE_WRITES, "block_state_writes");

    // Worker
    metric!(WORKER_TASKS_COMPLETED, "worker_tasks_completed_total");
    metric!(WORKER_TASKS_FAILED, "worker_tasks_failed_total");

    // Chain
    metric!(LOCAL_CHAIN_HEIGHT, "local_chain_height");
    metric!(REMOTE_CHAIN_HEIGHT, "remote_chain_height");
    metric!(VALIDATION_LAG, "validation_lag");
    metric!(REORGS_DETECTED, "reorgs_detected_total");
    metric!(REORG_DEPTH, "reorg_depth");

    // RPC
    metric!(RPC_REQUESTS_TOTAL, "rpc_requests_total");
    metric!(RPC_ERRORS_TOTAL, "rpc_errors_total");
    metric!(RPC_RETRY_ATTEMPTS_TOTAL, "rpc_retry_attempts_total");
    metric!(RPC_DEADLINE_EXCEEDED_TOTAL, "rpc_deadline_exceeded_total");
    metric!(BLOCK_FETCH_TIME, "block_fetch_time_seconds");
    metric!(CODE_FETCH_TIME, "code_fetch_time_seconds");
    metric!(WITNESS_FETCH_RPC_TIME, "witness_fetch_rpc_time_seconds");

    // Validated-chain reports (live with `--report-validation-endpoint`)
    metric!(VALIDATED_CHAIN_REPORTS, "validated_chain_reports_total");
    metric!(REPORTED_VALIDATED_HEIGHT, "reported_validated_height");

    // R2 witness source (live once the `--r2-*` flags configure a target)
    metric!(WITNESS_FETCH_R2_TIME, "witness_fetch_r2_time_seconds");
    metric!(R2_WITNESS_RETRY_ATTEMPTS_TOTAL, "r2_witness_retry_attempts_total");
    metric!(R2_WITNESS_ERRORS_TOTAL, "r2_witness_errors_total");
    metric!(R2_WITNESS_FRONTIER_MISSES_TOTAL, "r2_witness_frontier_misses_total");
    metric!(R2_TARGET_INFO, "r2_target_info");
    metric!(R2_NEGOTIATED_VERSION_INFO, "r2_negotiated_http_version_info");
    metric!(R2_CONNECTIONS, "r2_connections");

    // Contract cache
    metric!(CONTRACT_CACHE_HITS, "contract_cache_hits_total");
    metric!(CONTRACT_CACHE_MISSES, "contract_cache_misses_total");

    // Witness
    metric!(SALT_WITNESS_SIZE, "salt_witness_size_bytes");
    metric!(MPT_WITNESS_SIZE, "mpt_witness_size_bytes");
    metric!(SALT_WITNESS_KEYS, "salt_witness_keys");
    metric!(SALT_WITNESS_KVS_SIZE, "salt_witness_kvs_size_bytes");
}

/// State reads/writes per block (~ 10–5000 KV accesses).
const COUNT_BUCKETS_5K: &[f64] =
    &[1.0, 5.0, 10.0, 50.0, 100.0, 250.0, 500.0, 1000.0, 2500.0, 5000.0];

/// SALT witness key count (~ 10–500 keys).
const COUNT_BUCKETS_500: &[f64] = &[1.0, 5.0, 10.0, 25.0, 50.0, 100.0, 200.0, 500.0];

/// (metric_name, buckets) pairs applied via `set_buckets_for_metric` at startup.
const BUCKET_SPECS: &[(&str, &[f64])] = &[
    (names::BLOCK_STATE_READS, COUNT_BUCKETS_5K),
    (names::BLOCK_STATE_WRITES, COUNT_BUCKETS_5K),
    (names::SALT_WITNESS_KEYS, COUNT_BUCKETS_500),
    (names::SALT_WITNESS_SIZE, BYTE_BUCKETS),
    (names::SALT_WITNESS_KVS_SIZE, BYTE_BUCKETS),
    (names::MPT_WITNESS_SIZE, BYTE_BUCKETS),
    (names::REORG_DEPTH, REORG_DEPTH_BUCKETS),
];

/// Register metric descriptions for Prometheus.
fn register_metric_descriptions() {
    // Validation
    describe_histogram!(names::BLOCK_VALIDATION_TIME, "Block validation time (s)");
    describe_histogram!(names::WITNESS_VERIFICATION_TIME, "Witness verification time (s)");
    describe_histogram!(names::BLOCK_REPLAY_TIME, "EVM execution time (s)");
    describe_histogram!(names::SALT_UPDATE_TIME, "SALT update time (s)");
    describe_counter!(names::TRANSACTIONS_TOTAL, "Total transactions validated");
    describe_counter!(names::GAS_USED_TOTAL, "Total gas used in validated blocks");
    describe_histogram!(names::BLOCK_STATE_READS, "Plain kvs reads per block");
    describe_histogram!(names::BLOCK_STATE_WRITES, "Plain kvs writes per block");

    // Worker
    describe_counter!(names::WORKER_TASKS_COMPLETED, "Tasks completed by workers");
    describe_counter!(names::WORKER_TASKS_FAILED, "Tasks that failed");

    // Chain
    describe_gauge!(names::LOCAL_CHAIN_HEIGHT, "Local chain height");
    describe_gauge!(names::REMOTE_CHAIN_HEIGHT, "Remote chain height");
    describe_gauge!(names::VALIDATION_LAG, "Blocks pending validation (remote - local)");
    describe_counter!(names::REORGS_DETECTED, "Chain reorgs detected");
    describe_histogram!(names::REORG_DEPTH, "Reorg depth");

    // RPC
    describe_counter!(names::RPC_REQUESTS_TOTAL, "RPC requests made (one per logical call)");
    describe_counter!(
        names::RPC_ERRORS_TOTAL,
        "RPC errors (final failures only, not retried attempts)"
    );
    describe_counter!(
        names::RPC_RETRY_ATTEMPTS_TOTAL,
        "RPC transient retry attempts (before final outcome)"
    );
    describe_counter!(
        names::RPC_DEADLINE_EXCEEDED_TOTAL,
        "Logical RPC calls that gave up because their overall deadline elapsed"
    );
    describe_histogram!(names::BLOCK_FETCH_TIME, "Block fetch time (s)");
    describe_histogram!(names::CODE_FETCH_TIME, "Code fetch time (s)");
    describe_histogram!(names::WITNESS_FETCH_RPC_TIME, "Witness RPC fetch time (s)");

    // Validated-chain reports
    describe_counter!(
        names::VALIDATED_CHAIN_REPORTS,
        "mega_setValidatedChain reports by outcome: `accepted`, `refused` (the receiver does not \
         hold both blocks on its canonical chain and recorded nothing) or `failed` (the call \
         itself failed). A round with nothing new to report sends nothing and counts nothing"
    );
    describe_gauge!(
        names::REPORTED_VALIDATED_HEIGHT,
        "Validated block of the last chain the receiver accepted, 0 until one is. Flat while \
         `local_chain_height` advances means reports are not landing"
    );

    // R2 witness source
    describe_histogram!(
        names::WITNESS_FETCH_R2_TIME,
        "R2 witness fetch+decode time incl. internal retries, excl. concurrency-cap queue wait (s)"
    );
    describe_counter!(
        names::R2_WITNESS_RETRY_ATTEMPTS_TOTAL,
        "R2 witness GET retry attempts (before final outcome)"
    );
    describe_counter!(
        names::R2_WITNESS_ERRORS_TOTAL,
        "Failed R2 witness fetches by kind, each a block that fell back to RPC. Excludes \
         near-tip misses (`r2_witness_frontier_misses_total`), so `missing` is a bucket hole"
    );
    describe_counter!(
        names::R2_WITNESS_FRONTIER_MISSES_TOTAL,
        "R2 witness fetches with no object inside the frontier band below the polled head: \
         the uploader has not reached the block yet. Routine, so not counted as an error"
    );
    describe_gauge!(
        names::R2_NEGOTIATED_VERSION_INFO,
        "Protocol the R2 custom-domain target negotiated, as a constant-1 gauge labeled \
         `version` (h2 is the point of that target; http/1.1 means it silently degraded)"
    );
    describe_gauge!(
        names::R2_TARGET_INFO,
        "Configured R2 target, as a constant-1 gauge labeled `target` (join to give the \
         target-less R2 series a target dimension during a rollout)"
    );

    // Contract cache
    describe_counter!(names::CONTRACT_CACHE_HITS, "Contract cache hits");
    describe_counter!(names::CONTRACT_CACHE_MISSES, "Contract cache misses");

    // Witness
    describe_histogram!(names::SALT_WITNESS_SIZE, "Salt witness size (bytes)");
    describe_histogram!(names::MPT_WITNESS_SIZE, "MPT witness size (bytes)");
    describe_histogram!(names::SALT_WITNESS_KEYS, "Salt witness key count");
    describe_histogram!(names::SALT_WITNESS_KVS_SIZE, "Salt witness KVs size (bytes)");
}

/// Pre-register RPC method counters used by the validator so they appear in Prometheus output from
/// startup.
fn init_rpc_method_counters() {
    let methods = [
        RpcMethod::EthGetCodeByHash,
        RpcMethod::EthGetBlock,
        RpcMethod::EthBlockNumber,
        RpcMethod::EthGetHeader,
        RpcMethod::MegaGetBlockWitness,
        RpcMethod::MegaSetValidatedChain,
    ];
    for method in methods {
        let method_str = method.as_str();
        counter!(names::RPC_REQUESTS_TOTAL, "method" => method_str).increment(0);
        counter!(names::RPC_ERRORS_TOTAL, "method" => method_str).increment(0);
        counter!(names::RPC_RETRY_ATTEMPTS_TOTAL, "method" => method_str).increment(0);
        counter!(names::RPC_DEADLINE_EXCEEDED_TOTAL, "method" => method_str).increment(0);
    }
}

/// Pre-register the R2 witness-source counters (every error kind, plus the retry and
/// frontier-miss totals) so they appear in Prometheus output from startup, like the RPC method
/// counters above.
fn init_r2_witness_counters() {
    counter!(names::R2_WITNESS_RETRY_ATTEMPTS_TOTAL).increment(0);
    counter!(names::R2_WITNESS_FRONTIER_MISSES_TOTAL).increment(0);
    for kind in R2WitnessError::KINDS {
        counter!(names::R2_WITNESS_ERRORS_TOTAL, "kind" => *kind).increment(0);
    }
}

/// Tracks the latest known local and remote heights for lag computation.
static LOCAL_HEIGHT: AtomicU64 = AtomicU64::new(0);
static REMOTE_HEIGHT: AtomicU64 = AtomicU64::new(0);

fn update_lag() {
    let local = LOCAL_HEIGHT.load(Ordering::Relaxed);
    let remote = REMOTE_HEIGHT.load(Ordering::Relaxed);
    gauge!(names::VALIDATION_LAG).set(remote.saturating_sub(local) as f64);
}

/// Sync, validation, worker, and contract-cache metrics for the chain pipeline.
pub struct ChainMetrics;

impl ChainMetrics {
    /// Record validation timing and block statistics after successful validation.
    pub fn on_validation_success(
        duration: f64,
        stats: &ValidationStats,
        tx_count: u64,
        gas_used: u64,
    ) {
        histogram!(names::BLOCK_VALIDATION_TIME).record(duration);
        histogram!(names::WITNESS_VERIFICATION_TIME).record(stats.witness_verification_time);
        histogram!(names::BLOCK_REPLAY_TIME).record(stats.block_replay_time);
        histogram!(names::SALT_UPDATE_TIME).record(stats.salt_update_time);
        counter!(names::TRANSACTIONS_TOTAL).increment(tx_count);
        counter!(names::GAS_USED_TOTAL).increment(gas_used);
        histogram!(names::BLOCK_STATE_READS).record(stats.state_reads as f64);
        histogram!(names::BLOCK_STATE_WRITES).record(stats.state_writes as f64);
    }

    pub fn on_worker_task_done(worker_id: usize, success: bool) {
        let worker = worker_id.to_string();
        if success {
            counter!(names::WORKER_TASKS_COMPLETED, "worker_id" => worker).increment(1);
        } else {
            counter!(names::WORKER_TASKS_FAILED, "worker_id" => worker).increment(1);
        }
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

/// Record witness fetch size histograms.
fn on_witness_fetch(b: WitnessSizeBreakdown) {
    histogram!(names::SALT_WITNESS_SIZE).record(b.salt_size as f64);
    histogram!(names::SALT_WITNESS_KEYS).record(b.kvs_count as f64);
    histogram!(names::SALT_WITNESS_KVS_SIZE).record(b.salt_kvs_size as f64);
    histogram!(names::MPT_WITNESS_SIZE).record(b.mpt_size as f64);
}

/// How one `mega_setValidatedChain` report ended: the `outcome` label of
/// [`names::VALIDATED_CHAIN_REPORTS`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ReportOutcome {
    /// The receiver recorded the chain.
    Accepted,
    /// The receiver answered `accepted: false`: it does not hold both blocks on its canonical
    /// chain, and recorded nothing.
    Refused,
    /// The call itself failed: transport or RPC error, or the per-attempt timeout.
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

/// Metrics for the `mega_setValidatedChain` validation reporter.
pub struct ReportMetrics;

impl ReportMetrics {
    /// Pre-registers the report series once the reporter starts, so a receiver that never accepts
    /// a report shows as `accepted` stuck at 0 and a reported height of 0 rather than as missing
    /// series. Not part of [`ValidatorMetrics::init`]: with reporting disabled, a published
    /// height of 0 would read as reports failing to land.
    pub fn init() {
        for outcome in ReportOutcome::ALL {
            counter!(names::VALIDATED_CHAIN_REPORTS, "outcome" => outcome.as_str()).increment(0);
        }
        gauge!(names::REPORTED_VALIDATED_HEIGHT).set(0.0);
    }

    /// Records one report of the chain ending at `validated`. An accepted one also sets
    /// [`names::REPORTED_VALIDATED_HEIGHT`] to `validated`, which goes down when the report is of
    /// a chain a reorg rewound.
    pub fn record(outcome: ReportOutcome, validated: u64) {
        counter!(names::VALIDATED_CHAIN_REPORTS, "outcome" => outcome.as_str()).increment(1);
        if outcome == ReportOutcome::Accepted {
            gauge!(names::REPORTED_VALIDATED_HEIGHT).set(validated as f64);
        }
    }
}

/// R2 witness-source metrics (live once the `--r2-*` flags configure a target).
pub struct R2WitnessMetrics;

impl R2WitnessMetrics {
    /// Record a successful R2 witness fetch: duration (see [`names::WITNESS_FETCH_R2_TIME`]'s
    /// description for what it covers) plus the same size breakdown as `on_witness_fetch`, so the
    /// witness-size histograms count the blocks R2 serves as well as the ones RPC does.
    pub fn on_fetch_success(duration: f64, breakdown: WitnessSizeBreakdown) {
        histogram!(names::WITNESS_FETCH_R2_TIME).record(duration);
        on_witness_fetch(breakdown);
    }

    /// Record one retried R2 witness GET attempt (transport/429/5xx, before the final outcome).
    pub fn on_retry() {
        counter!(names::R2_WITNESS_RETRY_ATTEMPTS_TOTAL).increment(1);
    }

    /// Record a failed R2 witness fetch, labelled by [`R2WitnessError::kind`].
    pub fn on_error(kind: &'static str) {
        counter!(names::R2_WITNESS_ERRORS_TOTAL, "kind" => kind).increment(1);
    }

    /// Record an R2 witness fetch that found no object near the polled head — the uploader still
    /// catching up. Deliberately not an error: see [`names::R2_WITNESS_FRONTIER_MISSES_TOTAL`].
    pub fn on_frontier_miss() {
        counter!(names::R2_WITNESS_FRONTIER_MISSES_TOTAL).increment(1);
    }
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeSet;

    use metrics_util::debugging::DebuggingRecorder;

    use super::*;

    fn is_lowercase_snake_case(s: &str) -> bool {
        let mut chars = s.chars();
        matches!(chars.next(), Some('a'..='z')) &&
            chars.all(|c| matches!(c, 'a'..='z' | '0'..='9' | '_'))
    }

    /// Runtime Prometheus naming invariant: installs a `DebuggingRecorder`, exercises every
    /// validator metric registration and recording path (`metric!` constants + `BUCKET_SPECS`),
    /// and asserts every registered metric name matches `^[a-z][a-z0-9_]*$`.
    #[test]
    fn all_registered_prometheus_metric_names_are_snake_case() {
        for bad in [
            "",
            "StatelessValidator_foo",
            "stateless_validator_Bad",
            "stateless-validator_foo",
            "0_leading_digit",
            "stateless_validator.dot",
        ] {
            assert!(
                !is_lowercase_snake_case(bad),
                "expected invalid metric name `{bad}` to be rejected"
            );
        }

        let recorder = DebuggingRecorder::new();
        let snapshotter = recorder.snapshotter();
        let breakdown =
            WitnessSizeBreakdown { salt_size: 100, kvs_count: 10, salt_kvs_size: 80, mpt_size: 20 };

        metrics::with_local_recorder(&recorder, || {
            register_metric_descriptions();
            init_rpc_method_counters();
            init_r2_witness_counters();
            ReportMetrics::init();
            ReportMetrics::record(ReportOutcome::Accepted, 1);

            let stats = ValidationStats {
                state_reads: 1,
                state_writes: 1,
                witness_verification_time: 0.01,
                block_replay_time: 0.02,
                salt_update_time: 0.03,
            };
            ChainMetrics::on_validation_success(0.1, &stats, 1, 21_000);
            ChainMetrics::on_worker_task_done(0, true);
            ChainMetrics::on_worker_task_done(0, false);
            ChainMetrics::on_contract_cache_read(1, 1);
            ChainMetrics::set_local_height(1);
            ChainMetrics::set_remote_height(2);
            ChainMetrics::on_reorg(1);

            ValidatorMetrics.on_rpc_attempt(
                RpcMethod::EthGetCodeByHash,
                "p",
                RpcAttemptOutcome::Success,
                0.1,
            );
            ValidatorMetrics.on_rpc_attempt(
                RpcMethod::EthGetBlock,
                "p",
                RpcAttemptOutcome::Success,
                0.1,
            );
            ValidatorMetrics.on_rpc_attempt(
                RpcMethod::MegaGetBlockWitness,
                "p",
                RpcAttemptOutcome::Success,
                0.1,
            );
            ValidatorMetrics.on_rpc_retry(RpcMethod::EthGetBlock);
            ValidatorMetrics.on_rpc_deadline_exceeded(RpcMethod::EthGetBlock, 1.0);
            ValidatorMetrics.on_witness_fetch(breakdown);
            ValidatorMetrics.on_target("s3");
            ValidatorMetrics.on_connections(1);
            ValidatorMetrics.on_negotiated_version("h2");

            R2WitnessMetrics::on_fetch_success(0.1, breakdown);
            R2WitnessMetrics::on_retry();
            R2WitnessMetrics::on_error("timeout");
            R2WitnessMetrics::on_frontier_miss();
        });

        LOCAL_HEIGHT.store(0, Ordering::Relaxed);
        REMOTE_HEIGHT.store(0, Ordering::Relaxed);

        let mut registered = BTreeSet::new();
        let mut invalid = Vec::new();
        for (key, _, _, _) in snapshotter.snapshot().into_vec() {
            let name = key.key().name();
            if is_lowercase_snake_case(name) && name.starts_with("stateless_validator_") {
                registered.insert(name.to_owned());
            } else {
                invalid.push(name.to_owned());
            }
        }

        assert!(
            invalid.is_empty(),
            "non-snake_case or unprefixed stateless-validator metric(s): {invalid:?}"
        );
        assert!(
            registered.len() >= 37,
            "expected full stateless-validator metric coverage (>= 37 distinct metrics), got {}",
            registered.len()
        );

        for &(bucket_metric, _) in BUCKET_SPECS {
            assert!(
                is_lowercase_snake_case(bucket_metric),
                "BUCKET_SPECS metric `{bucket_metric}` must be lowercase snake_case"
            );
            assert!(
                registered.contains(bucket_metric),
                "BUCKET_SPECS references unregistered metric `{bucket_metric}`"
            );
        }
    }
}
