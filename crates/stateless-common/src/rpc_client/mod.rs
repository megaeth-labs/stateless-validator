//! Concrete RPC client for fetching blockchain data.
//!
//! Provides [`RpcClient`] — the HTTP-based client for fetching blocks, witnesses, and
//! contract bytecode from MegaETH nodes.
//!
//! ## Network resilience
//!
//! - **Multi-endpoint data support**: accepts an ordered list of data endpoints.
//! - **Multi-endpoint witness support**: accepts an ordered list of witness endpoints.
//! - **Concurrency limiting**: two independent [`tokio::sync::Semaphore`]s cap in-flight requests —
//!   one for data-endpoint calls (blocks/headers/code/tx), one for witness fetches — so a burst on
//!   one path cannot starve the other. `set_validated_chain` is unthrottled.
//! - **Retry model**: within a single logical call, each provider is attempted once per round. If
//!   all providers in a round fail, the client sleeps for round-level exponential backoff (capped
//!   at [`BackoffPolicy::max`](crate::BackoffPolicy)) and starts a new round. Load distribution
//!   differs by method type:
//!   - **Data** (blocks/headers/code/tx): round-robin starting provider rotates per call, so
//!     healthy endpoints share load evenly.
//!   - **Witness**: round always starts from provider 0 — the first witness endpoint is the
//!     primary, others are failover-only.
//! - **Deadlines**: retrying RPC methods have `_with_deadline` variants that take an
//!   `Option<Instant>`. With `Some(deadline)` the retry loop returns [`RpcDeadlineExceeded`] once
//!   the wall-clock deadline passes (and clamps each inter-round sleep so it doesn't overshoot).
//!   With `None` the loop retries forever — this is the validator's background-sync contract. The
//!   non-`_with_deadline` methods delegate to the deadline version with `None`.
//!   `set_validated_chain` is single-attempt, but still bounded by `per_attempt_timeout`.
//! - **Attempt bounds**: every provider attempt is capped by
//!   [`RpcClientConfig::per_attempt_timeout`] (a provider that accepts TCP but never replies
//!   rotates instead of wedging the loop), and the connect phase alone by
//!   [`RpcClientConfig::connect_timeout`] — an unreachable host whose handshake gets no answer
//!   fails fast instead of consuming the whole attempt budget.

mod retry;

use std::{
    collections::HashMap,
    sync::{
        Arc,
        atomic::{AtomicBool, AtomicUsize, Ordering},
    },
    time::{Duration, Instant},
};

use alloy_primitives::{B256, Bytes, U64, keccak256};
use alloy_provider::{Provider, RootProvider};
use alloy_rpc_client::ClientBuilder;
use alloy_rpc_types_eth::{Block, BlockId, BlockNumberOrTag, Header};
use eyre::{Context, Result, ensure, eyre};
use futures::future;
use op_alloy_network::Optimism;
use op_alloy_rpc_types::Transaction;
pub use retry::RpcDeadlineExceeded;
use retry::{AttemptCap, BoxFuture, endpoint_label, round_robin_probe, round_robin_with_backoff};
use revm::state::Bytecode;
use salt::SaltWitness;
use serde::{Deserialize, Serialize};
use stateless_core::{LightWitness, withdrawals::MptWitness};
use tokio::sync::Semaphore;
use tracing::{instrument, trace, warn};

use crate::{
    BackoffPolicy,
    metrics::{RpcAttemptOutcome, RpcMethod, RpcMetrics},
    witness_encoding::{decode_witness_response, decode_witness_response_light},
    witness_size::WitnessSizeBreakdown,
};

/// Configuration for [`RpcClient`] behavior.
#[derive(Clone)]
pub struct RpcClientConfig {
    /// Skip ECDSA signature verification and block hash verification.
    /// Enable for trusted data sources (e.g., debug-trace-server fetching from upstream RPC)
    /// where integrity checks are unnecessary overhead.
    pub skip_block_verification: bool,
    /// Optional metrics callbacks for tracking RPC performance.
    pub metrics: Option<Arc<dyn RpcMetrics>>,
    /// Maximum number of concurrent in-flight data-endpoint requests
    /// (blocks, headers, contract bytecode, transactions). `None` means unlimited.
    pub data_max_concurrent_requests: Option<usize>,
    /// Maximum number of concurrent in-flight witness fetches. Independent from the data cap so
    /// a burst of block fetches cannot starve witness retrieval (and vice versa). `None` means
    /// unlimited.
    pub witness_max_concurrent_requests: Option<usize>,
    /// Round-level exponential backoff policy for retrying RPC calls. When a call fails on
    /// every configured provider in a single round, the client sleeps for `initial` (with
    /// jitter) before the next round and doubles the sleep each round up to `max`. Retry is
    /// unbounded — caller-visible failures don't occur.
    pub rpc_retry: BackoffPolicy,
    /// Hard cap on a single provider attempt. Applied even when no overall deadline is set,
    /// so a provider that accepts TCP but never replies cannot wedge the retry loop —
    /// timing out the attempt rotates `round_robin_with_backoff` to the next provider.
    /// With `deadline = Some(d)`, nullable/unmined data probes (`find_header_with_deadline`,
    /// `get_transaction_by_hash_with_deadline`) run under `AttemptCap::ReserveHalf` (halving the
    /// remaining budget while untried providers remain, and bounding multi-second final-slot
    /// budgets above the 2s final-slot floor after a healthy provider already settled `Ok(None)`,
    /// capped at `per_attempt_timeout`), while non-probe data fetches (`get_block`, `get_header`,
    /// `get_code`, `get_latest_block_number`) retain `AttemptCap::Fixed` so honest slow transfers
    /// (such as large full-block fetches taking more than half the remaining budget) are not
    /// prematurely cut and duplicated across providers.
    pub per_attempt_timeout: Duration,
    /// Witness-specific override of [`Self::per_attempt_timeout`], applied only when the
    /// logical call carries a deadline. `None` inherits `per_attempt_timeout`.
    ///
    /// Exists because on the witness path the general cap is dead code: the witness stage
    /// budget sits below `per_attempt_timeout`, so `min(per_attempt, remaining)` always
    /// resolves to `remaining` and the first stalled endpoint can legally consume the
    /// entire stage — leaving no budget for another rotation, which is what turns one slow
    /// hop into a client-visible timeout. Deadline-bound witness attempts therefore run
    /// under `AttemptCap::ReserveHalf`: while the round still has an untried provider to
    /// rotate to, each attempt's window is `min(cap, per_attempt_timeout, remaining / 2)`,
    /// with the halving recomputed as the attempt starts — after any concurrency-permit
    /// wait — so neither a stalled hop nor a long permit queue can consume what a
    /// rotation still needs. The round's last hop, and every hop of a single-provider
    /// chain, takes the remainder whole under the ceiling instead: with no rotation left
    /// to reserve for, a slow-but-honest transfer must be allowed to finish. The
    /// configured value is a ceiling rather than the operative cap whenever the caller's
    /// deadline stays within the budget it was derived from — the halving term is then
    /// always at least as tight.
    ///
    /// Deadline-less witness fetches (the chain-sync prefetch) deliberately keep the
    /// general cap: with unbounded rounds, cutting a deterministically-slow-but-honest
    /// transfer at a value below its duration would re-cut it every round and wedge the
    /// fetch permanently instead of merely making it slow.
    pub witness_per_attempt_timeout: Option<Duration>,
    /// Bound on the TCP connect phase of a single HTTP attempt, applied to every provider
    /// through the shared HTTP client. Separate from `per_attempt_timeout` so an unreachable
    /// endpoint — a dead host, or a firewall silently dropping the handshake — fails and
    /// rotates within seconds, while an established connection keeps the full per-attempt
    /// budget for a slow multi-megabyte transfer. (A refused connection fails in
    /// milliseconds on its own; this bounds the no-reply case, which otherwise consumes the
    /// entire `per_attempt_timeout` on every attempt.)
    pub connect_timeout: Duration,
}

impl Default for RpcClientConfig {
    fn default() -> Self {
        Self {
            skip_block_verification: false,
            metrics: None,
            data_max_concurrent_requests: None,
            witness_max_concurrent_requests: None,
            // Round-level backoff: first cross-provider retry sleeps ~500ms, doubling up to
            // 30s. That's gentle enough to ride out near-tip witness generation latency (a
            // few seconds) without hammering upstream when something is genuinely broken.
            rpc_retry: BackoffPolicy::new(Duration::from_millis(500), Duration::from_secs(30)),
            // 20s is well above any healthy single-attempt latency (witness near-tip can take
            // several seconds; everything else is sub-second), but bounded enough that a
            // stalled (TCP-accept-no-reply) provider is detected within reasonable time.
            per_attempt_timeout: Duration::from_secs(20),
            witness_per_attempt_timeout: None,
            // 3s accommodates a WAN handshake that loses its first SYN (the retransmit fires
            // at ~1s) while keeping the cost of an unreachable provider to a quick rotation.
            connect_timeout: Duration::from_secs(3),
        }
    }
}

impl std::fmt::Debug for RpcClientConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RpcClientConfig")
            .field("skip_block_verification", &self.skip_block_verification)
            .field("metrics", &self.metrics.is_some())
            .field("data_max_concurrent_requests", &self.data_max_concurrent_requests)
            .field("witness_max_concurrent_requests", &self.witness_max_concurrent_requests)
            .field("rpc_retry", &self.rpc_retry)
            .field("per_attempt_timeout", &self.per_attempt_timeout)
            .field("witness_per_attempt_timeout", &self.witness_per_attempt_timeout)
            .field("connect_timeout", &self.connect_timeout)
            .finish()
    }
}

impl RpcClientConfig {
    /// Creates a config for validation mode (full verification).
    pub fn validator() -> Self {
        Self { skip_block_verification: false, ..Default::default() }
    }

    /// Creates a config for trace/debug mode (skip verification).
    pub fn trace_server() -> Self {
        Self { skip_block_verification: true, ..Default::default() }
    }

    /// Sets the metrics callbacks.
    pub fn with_metrics(mut self, metrics: Arc<dyn RpcMetrics>) -> Self {
        self.metrics = Some(metrics);
        self
    }
}

/// Request parameters for `mega_getBlockWitness`, sent to every provider in
/// [`RpcClient::witness_providers`].
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct WitnessRequestKeys {
    /// Block number as U64.
    pub block_number: U64,
    /// Block hash.
    pub block_hash: B256,
}

/// A `(number, hash)` block pointer as `mega_setValidatedChain` takes and reports it:
/// `{ "blockNumber": <hex quantity>, "blockHash": <hash> }`.
///
/// Mirrors the receiver's own `BlockRef` (mega-reth `megaeth_rpc::validator_chain`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct BlockRef {
    /// Block number.
    pub block_number: U64,
    /// Block hash.
    pub block_hash: B256,
}

impl BlockRef {
    /// The pointer to block `number` with hash `hash`.
    pub fn new(number: u64, hash: B256) -> Self {
        Self { block_number: U64::from(number), block_hash: hash }
    }
}

/// Response from `mega_setValidatedChain`: whether the receiver recorded the reported chain,
/// and the validated chain `(anchor, validated]` it holds after the call.
///
/// The receiver checks only that `anchor < validated` (an invalid-params error otherwise) and
/// that both blocks are on its durable canonical chain. A chain it does not hold (yet) is
/// refused with `accepted: false` and nothing written; an accepted one replaces whatever it
/// recorded before, so a report after a reorg may end below the previous one. On a refusal
/// either end reads as `None` when the receiver has nothing for it, or no longer holds its block
/// on its canonical chain.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SetValidatedChainResponse {
    /// Whether the receiver recorded the reported chain.
    pub accepted: bool,
    /// The receiver's anchor after the call.
    pub anchor: Option<BlockRef>,
    /// The receiver's highest validated block after the call.
    pub validated: Option<BlockRef>,
}

/// Error returned by the witness fetches that take a caller-computed provider range.
///
/// `NoProviderInRange` is a wiring failure, not a transport one: the caller's `skip` selected
/// past the configured witness endpoints. The constructor rejects an empty endpoint list, so
/// reaching this means a routing bug in the skip computation rather than a misconfiguration.
/// It is a typed error rather than an `assert!` so such a bug fails one request instead of the
/// process — which is the whole reason this type exists.
#[derive(Debug, thiserror::Error)]
pub enum WitnessFetchError {
    #[error("witness fetch skip={skip} leaves none of {configured} configured providers")]
    NoProviderInRange { skip: usize, configured: usize },
    #[error(transparent)]
    Deadline(#[from] RpcDeadlineExceeded),
}

/// Errors returned by [`RpcClient::get_codes`] / [`RpcClient::get_codes_with_deadline`].
///
/// - `VerificationFailure` is deterministic (upstream returned bytecode whose keccak does not match
///   the requested hash): validators should halt rather than retry.
/// - `Deadline` only surfaces from [`RpcClient::get_codes_with_deadline`] when the caller- supplied
///   deadline elapsed before every per-hash fetch completed. The unbounded [`RpcClient::get_codes`]
///   never produces this variant.
#[derive(Debug, thiserror::Error)]
pub enum CodeFetchError {
    #[error(
        "RPC provider returned bytecode with unexpected codehash: expected {requested:?}, got {actual:?}"
    )]
    VerificationFailure { requested: B256, actual: B256 },
    #[error(transparent)]
    Deadline(#[from] RpcDeadlineExceeded),
}

/// RPC client for MegaETH blockchain data.
///
/// Fetches contract bytecode, blocks, and witness data during stateless validation.
///
/// Cloning is cheap — all providers are `Arc`-backed internally.
#[derive(Debug, Clone)]
pub struct RpcClient {
    /// Ordered list of data providers. Data methods use round-robin load balancing: each call
    /// picks a starting provider via an atomic counter and cycles forward on failure.
    data_providers: Vec<RootProvider<Optimism>>,
    /// Metric/log labels for `data_providers`, parallel by index (see [`endpoint_label`]).
    data_provider_labels: Vec<Arc<str>>,
    /// Round-robin counter for selecting the starting data provider on each call.
    /// Shared across clones so load balancing is global per logical client.
    data_rr_counter: Arc<AtomicUsize>,
    /// Ordered list of witness providers. `get_witness` always starts from index 0 (primary);
    /// later entries are failover-only.
    witness_providers: Vec<RootProvider>,
    /// Metric/log labels for `witness_providers`, parallel by index (see [`endpoint_label`]).
    witness_provider_labels: Vec<Arc<str>>,
    /// Optional dedicated provider for reporting validated blocks.
    report_provider: Option<RootProvider>,
    /// Metric/log label for `report_provider` (see [`endpoint_label`]); `None` when unconfigured.
    report_provider_label: Option<Arc<str>>,
    /// Configuration controlling verification, retry, and concurrency behavior.
    config: RpcClientConfig,
    /// Semaphore capping concurrent in-flight data-endpoint requests
    /// (blocks, headers, contract bytecode, transactions).
    data_concurrency: Arc<Semaphore>,
    /// Semaphore capping concurrent in-flight witness fetches, independent of the data cap.
    witness_concurrency: Arc<Semaphore>,
}

impl RpcClient {
    /// Creates a new RPC client connected to MegaETH blockchain nodes.
    ///
    /// # Arguments
    /// * `data_apis` - HTTP URLs of the standard JSON-RPC endpoints for blocks and contract data
    ///   (tried in order)
    /// * `witness_apis` - HTTP URLs of the witness RPC endpoints (tried in order)
    pub fn new(data_apis: &[&str], witness_apis: &[&str]) -> Result<Self> {
        Self::new_with_config(data_apis, witness_apis, RpcClientConfig::default(), None)
    }

    /// Creates a new RPC client with custom configuration.
    ///
    /// # Arguments
    /// * `data_apis` - HTTP URLs of the standard JSON-RPC endpoints for blocks and contract data
    ///   (tried in order, non-empty)
    /// * `witness_apis` - HTTP URLs of the witness RPC endpoints (tried in order, non-empty)
    /// * `config` - Configuration controlling verification, retry, and concurrency behavior
    /// * `report_api` - Optional HTTP URL of the endpoint for reporting validated blocks
    pub fn new_with_config(
        data_apis: &[&str],
        witness_apis: &[&str],
        config: RpcClientConfig,
        report_api: Option<&str>,
    ) -> Result<Self> {
        if data_apis.is_empty() {
            return Err(eyre!("At least one data API URL must be provided"));
        }
        if witness_apis.is_empty() {
            return Err(eyre!("At least one witness API URL must be provided"));
        }

        // One shared HTTP client for every provider (connection pools are keyed per host), so
        // the connect-phase bound applies uniformly to data, witness, and report endpoints.
        let http_client = reqwest::Client::builder()
            .connect_timeout(config.connect_timeout)
            // Pinned to HTTP/1.1 on purpose. `stateless-r2` turns on reqwest's `http2` feature
            // for the R2 custom-domain target and Cargo unifies features workspace-wide, so
            // without this pin every JSON-RPC provider here would start offering h2 — and the
            // endpoints accept it. That would put the multi-MB witness payloads on one shared
            // connection per host under hyper's fixed 5MB connection / 2MB stream windows with
            // adaptive sizing off, capping throughput at roughly window/RTT over the
            // intercontinental links this client runs across. Moving the RPC path to h2 is a
            // change worth measuring on its own, not a side effect of a feature added for a
            // different client.
            .http1_only()
            .build()
            .context("Failed to build HTTP client")?;

        let data_providers = data_apis
            .iter()
            .map(|url| -> Result<RootProvider<Optimism>> {
                Ok(RootProvider::new(ClientBuilder::default().http_with_client(
                    http_client.clone(),
                    url.parse().context("Failed to parse data API URL")?,
                )))
            })
            .collect::<Result<Vec<_>>>()?;

        let witness_providers = witness_apis
            .iter()
            .map(|url| -> Result<RootProvider> {
                Ok(RootProvider::new(ClientBuilder::default().http_with_client(
                    http_client.clone(),
                    url.parse().context("Failed to parse witness API URL")?,
                )))
            })
            .collect::<Result<Vec<_>>>()?;

        // URLs above are already validated during provider construction, so labels only ever
        // derive from well-formed endpoints; the parallel-by-index vectors feed the retry
        // loop's per-endpoint metrics and logs.
        let data_provider_labels =
            data_apis.iter().enumerate().map(|(i, url)| endpoint_label(url, i)).collect();
        let witness_provider_labels =
            witness_apis.iter().enumerate().map(|(i, url)| endpoint_label(url, i)).collect();

        let report_provider = report_api
            .map(|url| -> Result<RootProvider> {
                Ok(RootProvider::new(ClientBuilder::default().http_with_client(
                    http_client.clone(),
                    url.parse().context("Failed to parse report API URL")?,
                )))
            })
            .transpose()?;
        let report_provider_label = report_api.map(|url| endpoint_label(url, 0));

        // `.max(1)` guards against `--data-max-concurrent-requests 0` (or the witness
        // equivalent) silently wedging every RPC call — `Semaphore::new(0)` blocks
        // `.acquire()` forever.
        let data_concurrency = Arc::new(Semaphore::new(
            config.data_max_concurrent_requests.unwrap_or(Semaphore::MAX_PERMITS).max(1),
        ));
        let witness_concurrency = Arc::new(Semaphore::new(
            config.witness_max_concurrent_requests.unwrap_or(Semaphore::MAX_PERMITS).max(1),
        ));

        Ok(Self {
            data_providers,
            data_provider_labels,
            data_rr_counter: Arc::new(AtomicUsize::new(0)),
            witness_providers,
            witness_provider_labels,
            report_provider,
            report_provider_label,
            config,
            data_concurrency,
            witness_concurrency,
        })
    }

    /// Returns whether block verification is skipped.
    pub fn skip_block_verification(&self) -> bool {
        self.config.skip_block_verification
    }

    /// Returns the number of configured data endpoints.
    pub fn data_provider_count(&self) -> usize {
        self.data_providers.len()
    }

    /// Returns the number of configured witness endpoints.
    pub fn witness_provider_count(&self) -> usize {
        self.witness_providers.len()
    }

    /// Returns whether a validation report endpoint is configured.
    pub fn reports_validation(&self) -> bool {
        self.report_provider.is_some()
    }

    /// Returns the credential-stripped `{idx}:{host}` metric/log label of the witness
    /// endpoint at `idx`, or `None` when out of range. Use this instead of the raw
    /// configured URL wherever an endpoint identity is logged.
    pub fn witness_provider_label(&self, idx: usize) -> Option<&str> {
        self.witness_provider_labels.get(idx).map(|label| &**label)
    }

    /// Wraps a data-method RPC call with round-robin load balancing and round-level backoff.
    ///
    /// Retries forever — transient failures never surface to callers. Use
    /// [`Self::call_with_deadline`] when the caller needs a bounded wait.
    async fn call<T: Send + 'static>(
        &self,
        method: RpcMethod,
        f: impl Fn(RootProvider<Optimism>) -> BoxFuture<Result<T>>,
    ) -> T {
        self.call_with_deadline(method, None, f).await.unwrap_or_else(|e| {
            // `None` deadline ⇒ retry loop is truly unbounded and this branch is unreachable.
            unreachable!("call() with None deadline cannot return RpcDeadlineExceeded: {e}")
        })
    }

    /// The data provider this call's first round starts at: rotated per call so healthy
    /// endpoints share load evenly. Within a round the order is fixed (start → start+1 → …).
    ///
    /// Safety: the constructor guarantees at least one data provider. The atomic op is
    /// skipped for a single provider — pointless contention otherwise.
    fn next_data_rr_start(&self) -> usize {
        let n = self.data_providers.len();
        if n > 1 { self.data_rr_counter.fetch_add(1, Ordering::Relaxed) % n } else { 0 }
    }

    /// Deadline-aware counterpart of [`Self::call`].
    ///
    /// With `deadline = Some(..)` the retry loop returns [`RpcDeadlineExceeded`] once the
    /// deadline passes, clamping each inter-round sleep so it doesn't overshoot. With
    /// `None` this is equivalent to [`Self::call`] and never returns `Err`.
    ///
    /// Each call performs rounds of "try every data provider once in round-robin order",
    /// starting at [`Self::next_data_rr_start`].
    async fn call_with_deadline<T: Send + 'static>(
        &self,
        method: RpcMethod,
        deadline: Option<Instant>,
        f: impl Fn(RootProvider<Optimism>) -> BoxFuture<Result<T>>,
    ) -> std::result::Result<T, RpcDeadlineExceeded> {
        self.call_with_deadline_at(method, deadline, false, f).await
    }

    /// [`Self::call_with_deadline`] with the caller's give-up disposition explicit:
    /// `best_effort = true` demotes the deadline give-up WARN to debug (the caller has
    /// declared deadline failure an expected outcome, not an incident) while metrics stay
    /// untouched.
    async fn call_with_deadline_at<T: Send + 'static>(
        &self,
        method: RpcMethod,
        deadline: Option<Instant>,
        best_effort: bool,
        f: impl Fn(RootProvider<Optimism>) -> BoxFuture<Result<T>>,
    ) -> std::result::Result<T, RpcDeadlineExceeded> {
        self.call_with_finish(
            method,
            deadline,
            best_effort,
            AttemptCap::Fixed(self.config.per_attempt_timeout),
            f,
            |v| Box::pin(async move { Ok(v) }),
        )
        .await
    }

    /// Nullable/unmined data-probe funnel into [`round_robin_probe`], used by
    /// [`Self::find_header_with_deadline`] and [`Self::get_transaction_by_hash_with_deadline`].
    ///
    /// Runs under [`AttemptCap::ReserveHalf`] with `ceiling = per_attempt_timeout`: when
    /// `deadline = Some(_)` and `per_attempt_timeout` exceeds the caller's deadline (e.g. default
    /// 20s vs `debug-trace-server`'s 13s `block_fetch_timeout`), a TCP-stalled provider cannot
    /// swallow the entire budget while untried providers remain, and on multi-second budgets
    /// (`> 2s`) a TCP-stalled final-slot backup after a healthy `null`/unmined answer is still
    /// bounded to `Timeout` so it settles cleanly without consuming the full deadline. Tight
    /// final-slot budgets (`<= 2s`) are handed whole to the last provider so honest responses are
    /// not prematurely cut, and any `DeadlineClamped` attempt returns `Err(RpcDeadlineExceeded)`.
    /// Non-probe data fetches (`get_block`, `get_header`, `get_code`, `get_latest_block_number`)
    /// use [`Self::call_with_finish`] under [`AttemptCap::Fixed`] instead so honest slow transfers
    /// are not prematurely cut at `remaining / 2`.
    async fn call_data_probe<W: Send + 'static, T: Send + 'static, FFin>(
        &self,
        method: RpcMethod,
        deadline: Option<Instant>,
        f: impl Fn(RootProvider<Optimism>) -> BoxFuture<Result<W>>,
        finish: impl Fn(W) -> FFin,
    ) -> std::result::Result<Option<T>, RpcDeadlineExceeded>
    where
        FFin: std::future::Future<Output = Result<Option<T>>> + Send,
    {
        round_robin_probe(
            &self.data_providers,
            &self.data_provider_labels,
            &self.data_concurrency,
            &self.config.rpc_retry,
            AttemptCap::ReserveHalf { ceiling: self.config.per_attempt_timeout },
            self.next_data_rr_start(),
            method,
            self.config.metrics.as_ref(),
            deadline,
            false,
            |provider, _provider_label| f(provider),
            |v, _provider_label| finish(v),
        )
        .await
    }

    /// Non-probe data-path funnel into [`round_robin_with_backoff`] with the retry loop's
    /// *finalize* step and per-attempt cap policy exposed: `f` runs under `attempt_cap`,
    /// `finish` after it, bounded by the deadline alone. Post-transport CPU work belongs in
    /// `finish` so it neither burns the rotation reserve nor reads as a provider stall, while a
    /// failure there still counts as that provider's error and rotates. Callers performing
    /// potentially large transfers (`get_block`, `get_header`, `get_code`,
    /// `get_latest_block_number`) pass [`AttemptCap::Fixed`] so honest slow transfers exceeding
    /// `remaining / 2` on an `N >= 2` pool finish on the first endpoint instead of being
    /// prematurely cut and duplicated; lightweight lookups (`get_chain_id_with_deadline`) may pass
    /// [`AttemptCap::ReserveHalf`].
    async fn call_with_finish<W: Send + 'static, T: Send + 'static>(
        &self,
        method: RpcMethod,
        deadline: Option<Instant>,
        best_effort: bool,
        attempt_cap: AttemptCap,
        f: impl Fn(RootProvider<Optimism>) -> BoxFuture<Result<W>>,
        finish: impl Fn(W) -> BoxFuture<Result<T>>,
    ) -> std::result::Result<T, RpcDeadlineExceeded> {
        round_robin_with_backoff(
            &self.data_providers,
            &self.data_provider_labels,
            &self.data_concurrency,
            &self.config.rpc_retry,
            attempt_cap,
            self.next_data_rr_start(),
            method,
            self.config.metrics.as_ref(),
            deadline,
            best_effort,
            |provider, _provider_label| f(provider),
            |v, _provider_label| finish(v),
        )
        .await
    }

    /// Gets contract bytecode for a code hash. Retries forever.
    pub async fn get_code(&self, hash: B256) -> Bytes {
        self.get_code_with_deadline(hash, None).await.expect("None deadline cannot time out")
    }

    /// Deadline-aware counterpart of [`Self::get_code`].
    ///
    /// An empty response (`"0x"`) for a non-empty codehash is treated as a transient error and
    /// rotates round-robin to the next provider. MegaETH RPC nodes return `"0x"` for codes they
    /// have not yet synced (rather than a JSON-RPC error); without this guard, an unsynced
    /// upstream would silently return zero bytes that then fail keccak verification, halting the
    /// validator. Retrying lets a sync-ready provider serve the request.
    pub async fn get_code_with_deadline(
        &self,
        hash: B256,
        deadline: Option<Instant>,
    ) -> std::result::Result<Bytes, RpcDeadlineExceeded> {
        self.call_with_deadline(RpcMethod::EthGetCodeByHash, deadline, move |provider| {
            Box::pin(async move {
                let bytes: Bytes =
                    provider.client().request("eth_getCodeByHash", (hash,)).await.map_err(|e| {
                        trace!(%hash, error = %e, "eth_getCodeByHash failed");
                        eyre!("eth_getCodeByHash for hash {hash:?} failed: {e}")
                    })?;
                // Guard against the legitimate case where the requested hash *is* the
                // empty-code hash — then `"0x"` is the correct answer and retrying would loop
                // forever. Every other empty response is treated as upstream-not-sync-ready.
                if bytes.is_empty() && hash != revm::primitives::KECCAK_EMPTY {
                    trace!(%hash, "eth_getCodeByHash returned empty bytecode (provider not sync-ready?)");
                    return Err(eyre!(
                        "eth_getCodeByHash for hash {hash:?} returned empty bytecode (provider may not be sync-ready)"
                    ));
                }
                Ok(bytes)
            })
        })
        .await
    }

    /// Gets a block by its identifier with optional transaction details. Retries forever.
    ///
    /// If `skip_block_verification` is enabled in config, skips integrity checks.
    /// Otherwise performs ECDSA signature and block hash verification — an integrity failure
    /// is treated as a retriable error (round-robin rotates to the next provider).
    pub async fn get_block(&self, block_id: BlockId, full_txs: bool) -> Block<Transaction> {
        self.get_block_with_deadline(block_id, full_txs, None)
            .await
            .expect("None deadline cannot time out")
    }

    /// Deadline-aware counterpart of [`Self::get_block`].
    ///
    /// Verification is the retry loop's *finalize* step, not part of the attempt window: it
    /// is per-transaction ECDSA recovery and re-encoding over a whole block — CPU-bound work
    /// that would otherwise both burn the rotation reserve and read as a provider stall,
    /// classifying a healthy endpoint serving a large block as stalled (see
    /// [`round_robin_with_backoff`]). A verification failure still counts as that provider's
    /// error, so a tampered block rotates exactly as a transport failure does.
    pub async fn get_block_with_deadline(
        &self,
        block_id: BlockId,
        full_txs: bool,
        deadline: Option<Instant>,
    ) -> std::result::Result<Block<Transaction>, RpcDeadlineExceeded> {
        let verify = !self.config.skip_block_verification;
        self.call_with_finish(
            RpcMethod::EthGetBlock,
            deadline,
            false,
            AttemptCap::Fixed(self.config.per_attempt_timeout),
            move |provider| {
                Box::pin(async move { do_get_block_unchecked(&provider, block_id, full_txs).await })
            },
            move |block| {
                Box::pin(async move {
                    if verify { verify_block_on_blocking_pool(block).await } else { Ok(block) }
                })
            },
        )
        .await
    }

    /// Gets a block by its identifier without integrity checks. Retries forever.
    ///
    /// Use this for trusted data sources (e.g., debug-trace-server fetching from upstream RPC)
    /// where integrity checks are unnecessary overhead.
    pub async fn get_block_unchecked(
        &self,
        block_id: BlockId,
        full_txs: bool,
    ) -> Block<Transaction> {
        self.call(RpcMethod::EthGetBlock, move |provider| {
            Box::pin(async move { do_get_block_unchecked(&provider, block_id, full_txs).await })
        })
        .await
    }

    /// Gets the chain ID (`eth_chainId`) from the blockchain, bounded by `deadline`.
    ///
    /// Uses [`AttemptCap::ReserveHalf`] under a deadline so a stalled primary cannot consume
    /// the entire budget and starve rotation to healthy backups even when the caller's deadline
    /// is at or below `per_attempt_timeout`.
    pub async fn get_chain_id_with_deadline(
        &self,
        deadline: Option<Instant>,
    ) -> std::result::Result<u64, RpcDeadlineExceeded> {
        self.call_with_finish(
            RpcMethod::EthChainId,
            deadline,
            false,
            AttemptCap::ReserveHalf { ceiling: self.config.per_attempt_timeout },
            |provider| {
                Box::pin(async move {
                    provider.get_chain_id().await.context("Failed to get chain ID").map_err(|e| {
                        trace!(error = %e, "eth_chainId failed");
                        e
                    })
                })
            },
            |v| Box::pin(async move { Ok(v) }),
        )
        .await
    }

    /// Gets the current latest block number from the blockchain. Retries forever.
    pub async fn get_latest_block_number(&self) -> u64 {
        self.get_latest_block_number_with_deadline(None)
            .await
            .expect("None deadline cannot time out")
    }

    /// Deadline-aware counterpart of [`Self::get_latest_block_number`].
    pub async fn get_latest_block_number_with_deadline(
        &self,
        deadline: Option<Instant>,
    ) -> std::result::Result<u64, RpcDeadlineExceeded> {
        self.latest_block_number_at(deadline, false).await
    }

    /// [`Self::get_latest_block_number_with_deadline`] for best-effort probes: a deadline
    /// give-up logs at debug instead of WARN, because the caller degrades the failure
    /// itself (e.g. the trace server's throttled tip seed skips one memoization round).
    /// The deadline-exceeded metric still fires — only the operator-paging log is demoted.
    pub async fn get_latest_block_number_best_effort(
        &self,
        deadline: Option<Instant>,
    ) -> std::result::Result<u64, RpcDeadlineExceeded> {
        self.latest_block_number_at(deadline, true).await
    }

    async fn latest_block_number_at(
        &self,
        deadline: Option<Instant>,
        best_effort: bool,
    ) -> std::result::Result<u64, RpcDeadlineExceeded> {
        self.call_with_deadline_at(RpcMethod::EthBlockNumber, deadline, best_effort, |provider| {
            Box::pin(async move {
                provider.get_block_number().await.context("Failed to get block number").map_err(
                    |e| {
                        trace!(error = %e, "eth_blockNumber failed");
                        e
                    },
                )
            })
        })
        .await
    }

    /// Gets the block header by block ID. Retries forever.
    ///
    /// Uses `eth_getHeaderByNumber` / `eth_getHeaderByHash` instead of `eth_getBlockByNumber`
    /// to avoid transferring the transaction hash list. Even without full transaction objects,
    /// `eth_getBlockByNumber` still returns all transaction hashes, which is significant
    /// at high TPS.
    ///
    /// When `verify_hash` is true, computes `hash_slow()` to verify the header hash matches
    /// the RPC-provided hash. This is important when initializing from a trusted start block
    /// hash, but can be skipped when the header will be verified downstream (e.g., via
    /// `verify_block_integrity`) or when running in a trusted context like the trace server.
    pub async fn get_header(&self, block_id: BlockId, verify_hash: bool) -> Header {
        self.get_header_with_deadline(block_id, verify_hash, None)
            .await
            .expect("None deadline cannot time out")
    }

    /// Deadline-aware counterpart of [`Self::get_header`].
    pub async fn get_header_with_deadline(
        &self,
        block_id: BlockId,
        verify_hash: bool,
        deadline: Option<Instant>,
    ) -> std::result::Result<Header, RpcDeadlineExceeded> {
        self.call_with_deadline(RpcMethod::EthGetHeader, deadline, move |provider| {
            Box::pin(async move {
                do_get_header(&provider, block_id, verify_hash).await.map_err(|e| {
                    trace!(?block_id, error = %e, "get_header failed");
                    e
                })
            })
        })
        .await
    }

    /// Gets just the block hash for a block number. Retries forever.
    pub async fn get_block_hash(&self, block_number: u64) -> B256 {
        self.get_header(BlockId::Number(BlockNumberOrTag::Number(block_number)), false).await.hash
    }

    /// Like [`Self::get_header`], except that a block healthy data endpoints answer `null` for
    /// is `None` instead of a failure to retry.
    ///
    /// See [`Self::find_header_with_deadline`] for the multi-provider `null` and transient-error
    /// invariant; with no deadline, transport, RPC, and verification failures retry forever only
    /// while every configured provider is failing (zero healthy providers settled `null`).
    ///
    /// For lookups where "no such block" is itself the answer — checking an operator-supplied
    /// block against the canonical chain — rather than for a block that must exist.
    pub async fn find_header(&self, block_id: BlockId, verify_hash: bool) -> Option<Header> {
        self.find_header_with_deadline(block_id, verify_hash, None)
            .await
            .expect("None deadline cannot time out")
    }

    /// Deadline-aware counterpart of [`Self::find_header`].
    ///
    /// # Multi-provider `null` and transient-error invariant
    ///
    /// Starting from [`Self::next_data_rr_start`], probes each configured data provider once per
    /// round with **zero backoff sleep** between `null` responses so a lagging replica cannot
    /// cause a false `Ok(None)` on fresh tip blocks:
    /// - As soon as any provider returns a valid (and, if `verify_hash`, hash-verified) header,
    ///   returns `Ok(Some(header))` immediately.
    /// - A provider answering `null` (`Ok(None)`) is marked settled and the loop advances
    ///   immediately (zero backoff sleep) to the remaining providers in the round.
    /// - Transport, RPC, per-attempt timeout, and header-verification failures rotate immediately
    ///   to the next provider in the round.
    /// - If every provider answers `null` (1 call when `N == 1`, exact `N` calls with zero backoff
    ///   when all `N` answer `null`), returns `Ok(None)` immediately.
    /// - If at least one healthy provider settled with `null` in the round while other provider(s)
    ///   failed (error or per-attempt timeout), settles cleanly to `Ok(None)` at the end of that
    ///   round without retrying the failing backup(s) — preserving multi-endpoint HA instead of
    ///   turning a down or rate-limited backup into an N-of-N SPOF.
    /// - Only when **every** provider fails in a round (zero healthy providers answered `null`)
    ///   does the loop back off and retry across rounds up to `deadline` (returning
    ///   `Err(RpcDeadlineExceeded)` if `deadline` elapses, or retrying indefinitely when `deadline
    ///   == None`).
    pub async fn find_header_with_deadline(
        &self,
        block_id: BlockId,
        verify_hash: bool,
        deadline: Option<Instant>,
    ) -> std::result::Result<Option<Header>, RpcDeadlineExceeded> {
        self.call_data_probe(
            RpcMethod::EthGetHeader,
            deadline,
            move |provider| {
                Box::pin(async move {
                    do_find_header(&provider, block_id, verify_hash).await.map_err(|e| {
                        trace!(?block_id, error = %e, "find_header failed");
                        e
                    })
                })
            },
            |opt| async move { Ok(opt) },
        )
        .await
    }

    /// Gets execution witness data for a specific block. Retries forever.
    ///
    /// Uses primary-failover rather than round-robin: each round starts from provider 0
    /// (the primary), falling through to later providers only on failure. If every provider
    /// fails in a round, sleeps for round-level exponential backoff and starts another round.
    /// This keeps the primary endpoint as the hot path (cache-friendly) while still
    /// tolerating its temporary outages.
    pub async fn get_witness(&self, number: u64, hash: B256) -> (SaltWitness, MptWitness) {
        self.get_witness_with_deadline(number, hash, None)
            .await
            .expect("None deadline cannot time out")
    }

    /// Deadline-aware counterpart of [`Self::get_witness`].
    pub async fn get_witness_with_deadline(
        &self,
        number: u64,
        hash: B256,
        deadline: Option<Instant>,
    ) -> std::result::Result<(SaltWitness, MptWitness), RpcDeadlineExceeded> {
        let witness = self
            .witness_round_robin(
                0..self.witness_providers.len(),
                number,
                hash,
                deadline,
                decode_witness_response,
                "Witness decoded",
            )
            .await?;

        if let Some(ref metrics) = self.config.metrics {
            metrics.on_witness_fetch(WitnessSizeBreakdown::new(&witness.0, &witness.1));
        }
        Ok(witness)
    }

    /// Zero-validation counterpart of [`Self::get_witness`] for execution-only
    /// consumers: decodes just the light witness (kvs + levels, no
    /// elliptic-curve work — see `stateless_core::light_witness` for the
    /// safety model). Consumers that later need the full witness (e.g. to
    /// assemble test fixtures) re-fetch it via [`Self::get_witness`].
    ///
    /// The `on_witness_fetch` size metric is not recorded here — the exact
    /// breakdown needs the proof's commitment count. Callers that want a size
    /// signal can record `WitnessSizeBreakdown::new_light` (a documented
    /// lower bound) themselves.
    pub async fn get_witness_light(&self, number: u64, hash: B256) -> (LightWitness, MptWitness) {
        self.get_witness_light_with_deadline(number, hash, None)
            .await
            .expect("None deadline cannot time out")
    }

    /// Deadline-aware counterpart of [`Self::get_witness_light`].
    pub async fn get_witness_light_with_deadline(
        &self,
        number: u64,
        hash: B256,
        deadline: Option<Instant>,
    ) -> std::result::Result<(LightWitness, MptWitness), RpcDeadlineExceeded> {
        self.witness_round_robin(
            0..self.witness_providers.len(),
            number,
            hash,
            deadline,
            decode_witness_response_light,
            "Witness light-decoded",
        )
        .await
    }

    /// Like [`Self::get_witness_light_with_deadline`], but skips the first `skip` witness
    /// providers, for callers that know those endpoints cannot serve the request (e.g. an
    /// internal generator that has pruned the block). Logged endpoint labels keep their
    /// position in the full configured witness endpoint list, and the shared witness
    /// concurrency cap still applies.
    ///
    /// Returns [`WitnessFetchError::NoProviderInRange`] when `skip` selects past the
    /// configured witness endpoints — a routing bug fails this one request rather than the
    /// process.
    pub async fn get_witness_light_with_deadline_from(
        &self,
        skip: usize,
        number: u64,
        hash: B256,
        deadline: Option<Instant>,
    ) -> std::result::Result<(LightWitness, MptWitness), WitnessFetchError> {
        // Checked here, where the caller-computed value enters, rather than deeper in the
        // rotation: every other witness fetch builds its range from the provider count and
        // cannot be out of range, so this is the only place the check has anything to do.
        let configured = self.witness_providers.len();
        if skip >= configured {
            return Err(WitnessFetchError::NoProviderInRange { skip, configured });
        }
        Ok(self
            .witness_round_robin(
                skip..configured,
                number,
                hash,
                deadline,
                decode_witness_response_light,
                "Witness light-decoded",
            )
            .await?)
    }

    /// Like [`Self::get_witness_light`], but consults only the FIRST witness provider —
    /// the complement of [`Self::get_witness_light_with_deadline_from`]: that one skips
    /// providers that cannot have the witness anymore (pruned), this one is for callers
    /// that know the later providers cannot have it *yet* (e.g. it is still being
    /// generated upstream). Retries the single provider with round backoff indefinitely;
    /// callers bound the wait with their own timeout around the future. Deliberately no
    /// `deadline` parameter: an expired caller budget is a routing decision, not a failed
    /// logical call, and must not increment the `on_rpc_deadline_exceeded` metric the
    /// client's deadline path records.
    pub async fn get_witness_light_first_provider_only(
        &self,
        number: u64,
        hash: B256,
    ) -> (LightWitness, MptWitness) {
        self.witness_round_robin(
            0..1,
            number,
            hash,
            None,
            decode_witness_response_light,
            "Witness light-decoded",
        )
        .await
        .expect("None deadline cannot time out")
    }

    /// Shared `mega_getBlockWitness` retry loop: primary-failover rounds (always start from
    /// the first selected provider so the primary takes all traffic while healthy; backups
    /// are touched only while it is failing), each attempt one RPC round trip followed by the
    /// caller-chosen `decode` (see [`fetch_witness_wire`] / [`decode_witness_wire`]).
    ///
    /// `providers` selects the contiguous index range of witness providers in the rotation;
    /// the logged endpoint labels stay aligned with the full configured list because each
    /// label bakes in its original index (see [`endpoint_label`]).
    ///
    /// Every caller builds `providers` from the configured provider count, so the range is
    /// non-empty and in bounds by construction; the one caller-supplied value (`skip`) is
    /// checked in [`Self::get_witness_light_with_deadline_from`] before it gets here.
    // A `warn`-level span (not the usual `info`) so it stays enabled at the default `warn` log
    // filter: the generic retry loop's per-attempt failure logs then inherit `block_number`,
    // which they cannot see otherwise, so an endpoint stall/error is traceable to its block.
    #[instrument(level = "warn", skip_all, fields(block_number = number, block_hash = %hash))]
    async fn witness_round_robin<T: Send + 'static>(
        &self,
        providers: std::ops::Range<usize>,
        number: u64,
        hash: B256,
        deadline: Option<Instant>,
        decode: fn(&str) -> std::result::Result<T, crate::WitnessDecodingError>,
        trace_msg: &'static str,
    ) -> std::result::Result<T, RpcDeadlineExceeded> {
        debug_assert!(
            !providers.is_empty() && providers.end <= self.witness_providers.len(),
            "witness provider range ({providers:?}) must select at least one of {} providers",
            self.witness_providers.len()
        );
        // Deadline-bound witness attempts run under the reserve-half policy: the tightest of
        // the configured ceiling, the general per-attempt timeout, and — recomputed at each
        // attempt, after any permit wait — half of what the call still has, so neither a
        // stalled hop nor a long permit queue can leave the rotation nothing
        // (`witness_per_attempt_timeout` documents the full contract). A deadline-less fetch
        // keeps the general cap, since it must be able to out-wait transfers slower than the
        // witness cap.
        let attempt_cap = match (deadline, self.config.witness_per_attempt_timeout) {
            (Some(_), Some(cap)) => {
                AttemptCap::ReserveHalf { ceiling: cap.min(self.config.per_attempt_timeout) }
            }
            _ => AttemptCap::Fixed(self.config.per_attempt_timeout),
        };
        round_robin_with_backoff(
            &self.witness_providers[providers.clone()],
            &self.witness_provider_labels[providers],
            &self.witness_concurrency,
            &self.config.rpc_retry,
            attempt_cap,
            0,
            RpcMethod::MegaGetBlockWitness,
            self.config.metrics.as_ref(),
            deadline,
            false,
            |provider, _provider_label| {
                Box::pin(async move { fetch_witness_wire(&provider, number, hash).await })
            },
            move |wire, provider_label| {
                Box::pin(async move {
                    decode_witness_wire(wire, &provider_label, number, hash, decode, trace_msg)
                        .await
                })
            },
        )
        .await
    }

    /// Reports the validated chain `(anchor, validated]` via `mega_setValidatedChain` on the
    /// dedicated report endpoint. `anchor` must be below `validated`; see
    /// [`SetValidatedChainResponse`] for what the receiver checks and answers.
    pub async fn set_validated_chain(
        &self,
        anchor: BlockRef,
        validated: BlockRef,
    ) -> Result<SetValidatedChainResponse> {
        let provider =
            self.report_provider.as_ref().ok_or_else(|| eyre!("Report provider not configured"))?;
        let attempt_start = Instant::now();
        // Single-attempt report call (no round-robin), so it classifies its own outcome the same
        // way the retry loop does: returned error vs per-attempt stall.
        let (result, outcome) = match tokio::time::timeout(
            self.config.per_attempt_timeout,
            provider.client().request::<_, SetValidatedChainResponse>(
                "mega_setValidatedChain",
                (anchor, validated),
            ),
        )
        .await
        {
            Ok(Ok(response)) => (Ok(response), RpcAttemptOutcome::Success),
            Ok(Err(e)) => {
                trace!(error = %e, "mega_setValidatedChain failed");
                (Err(eyre!("Failed to set validated chain: {e}")), RpcAttemptOutcome::Error)
            }
            Err(_) => {
                warn!(
                    method = RpcMethod::MegaSetValidatedChain.as_str(),
                    attempt_timeout_ms = self.config.per_attempt_timeout.as_millis() as u64,
                    "Report RPC stalled past per-attempt timeout",
                );
                (
                    Err(eyre!(
                        "mega_setValidatedChain timed out after {:?} (per_attempt_timeout)",
                        self.config.per_attempt_timeout
                    )),
                    RpcAttemptOutcome::Timeout,
                )
            }
        };
        if let Some(ref metrics) = self.config.metrics {
            let provider_label = self.report_provider_label.as_deref().unwrap_or("report");
            metrics.on_rpc_attempt(
                RpcMethod::MegaSetValidatedChain,
                provider_label,
                outcome,
                attempt_start.elapsed().as_secs_f64(),
            );
        }
        result
    }

    /// Gets contract bytecode for multiple code hashes concurrently.
    ///
    /// When `verify` is `true`, each returned bytecode's keccak hash is checked against its
    /// requested code hash inside the same per-hash future, so hashing runs concurrently
    /// with the remaining fetches.
    ///
    /// # Fail-fast on mismatch
    ///
    /// A single hash mismatch aborts the whole batch with an `Err`, and the bytecodes for the
    /// other (concurrently-fetched and verified) hashes in the same batch are **discarded** —
    /// they are not returned and not cached. This is an intentional security tradeoff: a
    /// misbehaving or malicious upstream in the batch taints the entire fetch, and we would
    /// rather re-do the round-trip than risk priming the cache with any byte from a provider
    /// that has demonstrated bad data in this batch. A persistently-misbehaving upstream will
    /// cause repeated failures for any block touching the offending contract until the
    /// operator intervenes — failure is the intended signal, not silent skipping.
    ///
    /// # Return type
    ///
    /// Returns plain `Bytecode`: it is already internally reference-counted, so it shares one
    /// underlying allocation with the [`crate::ContractCache`] end-to-end without an outer `Arc`.
    /// Callers that feed into the verified `ContractCache` tiers should pass `verify = true`; the
    /// cache itself trusts memory/disk hits and does not re-verify.
    pub async fn get_codes(
        &self,
        hashes: &[B256],
        verify: bool,
    ) -> std::result::Result<HashMap<B256, Bytecode>, CodeFetchError> {
        self.get_codes_with_deadline(hashes, verify, None).await
    }

    /// Deadline-aware counterpart of [`Self::get_codes`].
    ///
    /// The same deadline is applied to every per-hash fetch; if it fires during any fetch
    /// the whole batch aborts with `Err(CodeFetchError::Deadline(..))`. With `deadline = None`
    /// the per-hash retries are unbounded and this function can only fail with
    /// `VerificationFailure`.
    pub async fn get_codes_with_deadline(
        &self,
        hashes: &[B256],
        verify: bool,
        deadline: Option<Instant>,
    ) -> std::result::Result<HashMap<B256, Bytecode>, CodeFetchError> {
        // `try_join_all` cancels the remaining per-hash futures on the first error — a
        // `VerificationFailure` or `Deadline` on one hash stops the rest of the batch
        // immediately and releases their concurrency permits, so a slow straggler can't
        // hold permits until its own per-attempt timeout fires.
        future::try_join_all(hashes.iter().map(|&hash| async move {
            let bytes = self.get_code_with_deadline(hash, deadline).await?;
            let code = Bytecode::new_raw(bytes);
            if verify {
                let actual = code.hash_slow();
                if actual != hash {
                    return Err(CodeFetchError::VerificationFailure { requested: hash, actual });
                }
            }
            Ok::<_, CodeFetchError>((hash, code))
        }))
        .await
        .map(|pairs| pairs.into_iter().collect())
    }

    /// Gets the transaction by hash and returns its containing block hash. Retries forever only
    /// while every configured data provider is failing.
    ///
    /// Returns `Ok(None)` when healthy data provider(s) confirm the tx is not found, or `Err`
    /// when no provider returned a mined copy and at least one healthy provider reported the tx
    /// as pending (missing `block_hash` or `transaction_index`). See
    /// [`Self::get_transaction_by_hash_with_deadline`] for the multi-provider probe,
    /// HA-preserving settlement, and reorg-lag tradeoff.
    pub async fn get_transaction_by_hash(
        &self,
        tx_hash: B256,
    ) -> Result<Option<(Transaction, B256)>> {
        match self.get_transaction_by_hash_with_deadline(tx_hash, None).await {
            Ok(ok) => ok,
            // `None` deadline ⇒ retry loop is truly unbounded and this branch is unreachable.
            Err(e) => unreachable!("None deadline cannot time out: {e}"),
        }
    }

    /// Deadline-aware counterpart of [`Self::get_transaction_by_hash`].
    ///
    /// # Multi-provider `null`/pending and transient-error invariant
    ///
    /// Starting from [`Self::next_data_rr_start`], probes each configured data provider once per
    /// round with **zero backoff sleep** between `null`/pending responses so a lagging replica
    /// cannot cause a false not-found or pending result on a freshly mined transaction:
    /// - As soon as any provider returns a mined transaction (both `block_hash` and
    ///   `transaction_index` present), returns `Ok(Ok(Some((tx, block_hash))))` immediately.
    /// - A provider answering `null` (`Ok(None)`) or an unmined/pending transaction
    ///   (`block_hash.is_none() || transaction_index.is_none()`) is marked settled and the loop
    ///   advances immediately (zero backoff sleep) to the remaining providers in the round.
    /// - Transport, RPC, and per-attempt timeout failures rotate immediately to the next provider
    ///   in the round.
    /// - Once the round finishes with no mined copy and at least one healthy provider settled (all
    ///   `N` answered `null`/pending, or some answered `null`/pending while backup(s) failed with
    ///   errors/timeouts), settles cleanly without retrying failing backups: returns `Ok(Err(..))`
    ///   if any healthy provider reported the transaction as pending, else `Ok(Ok(None))`.
    /// - Only when **every** provider fails in a round (zero healthy providers answered
    ///   `null`/pending) does the loop back off and retry across rounds up to `deadline` (returning
    ///   `Err(RpcDeadlineExceeded)` if `deadline` elapses).
    ///
    /// # Reorg lag tradeoff
    ///
    /// During a brief reorg lag window where synced providers report `null`/pending for an
    /// orphaned transaction while a lagging replica still reports a mined copy
    /// `(block_hash, transaction_index)`, probing across all providers deterministically returns
    /// that mined copy rather than the synced `null`/pending answer. This is an accepted tradeoff
    /// of non-canonical by-hash probing over a symmetric round-robin data pool: it favors
    /// continuous fresh-tip replication-lag availability over rare reorg windows, because a
    /// symmetric pool has no designated canonical leader and cannot reliably distinguish a stale
    /// fork from a freshly mined canonical tip on disagreement without risking false rejections
    /// of canonical transactions.
    pub async fn get_transaction_by_hash_with_deadline(
        &self,
        tx_hash: B256,
        deadline: Option<Instant>,
    ) -> std::result::Result<Result<Option<(Transaction, B256)>>, RpcDeadlineExceeded> {
        let saw_pending = AtomicBool::new(false);
        let mined = self
            .call_data_probe(
                RpcMethod::EthGetTransactionByHash,
                deadline,
                move |provider| {
                    Box::pin(async move {
                        provider.get_transaction_by_hash(tx_hash).await.map_err(|e| {
                            trace!(%tx_hash, error = %e, "get_transaction_by_hash failed");
                            eyre::Error::from(e)
                        })
                    })
                },
                |opt| {
                    let res = match opt {
                        Some(tx) => match (tx.block_hash, tx.transaction_index) {
                            (Some(h), Some(_)) => Some((tx, h)),
                            _ => {
                                saw_pending.store(true, Ordering::Relaxed);
                                None
                            }
                        },
                        None => None,
                    };
                    std::future::ready(Ok(res))
                },
            )
            .await?;

        Ok(match mined {
            Some(pair) => Ok(Some(pair)),
            None if saw_pending.load(Ordering::Relaxed) => {
                Err(eyre!("Transaction {} is pending and has no block hash", tx_hash))
            }
            None => Ok(None),
        })
    }
}

/// Fetches a block by ID without integrity verification.
async fn do_get_block_unchecked(
    provider: &RootProvider<Optimism>,
    block_id: BlockId,
    full_txs: bool,
) -> Result<Block<Transaction>> {
    let block = if full_txs {
        provider.get_block(block_id).full().await?
    } else {
        provider.get_block(block_id).await?
    };

    let block = block.ok_or_else(|| eyre!("Block {:?} not found", block_id))?;

    // Verify block_id matches the returned block
    match block_id {
        BlockId::Number(BlockNumberOrTag::Number(num)) => {
            ensure!(
                block.header.number == num,
                "Block number mismatch: requested {}, got {}",
                num,
                block.header.number
            );
        }
        BlockId::Hash(hash) => {
            ensure!(
                block.header.hash == hash.block_hash,
                "Block hash mismatch: requested {:?}, got {:?}",
                hash.block_hash,
                block.header.hash
            );
        }
        _ => {} // Skip for latest, earliest, pending, etc.
    }

    Ok(block)
}

/// Fetches a block header by block ID with optional hash verification.
async fn do_get_header(
    provider: &RootProvider<Optimism>,
    block_id: BlockId,
    verify_hash: bool,
) -> Result<Header> {
    do_find_header(provider, block_id, verify_hash)
        .await?
        .ok_or_else(|| eyre!("Header {block_id:?} not found"))
}

/// [`do_get_header`], with a `null` answer — the endpoint has no such block — kept apart from
/// failures as `Ok(None)`.
async fn do_find_header(
    provider: &RootProvider<Optimism>,
    block_id: BlockId,
    verify_hash: bool,
) -> Result<Option<Header>> {
    let result = match block_id {
        BlockId::Hash(hash) => provider
            .client()
            .request::<_, Option<Header>>("eth_getHeaderByHash", (hash.block_hash,))
            .await
            .map_err(|e| eyre!("eth_getHeaderByHash for {} failed: {e}", hash.block_hash)),
        BlockId::Number(tag) => provider
            .client()
            .request::<_, Option<Header>>("eth_getHeaderByNumber", (tag,))
            .await
            .map_err(|e| eyre!("eth_getHeaderByNumber for {:?} failed: {e}", tag)),
    };

    let Some(header) = result? else { return Ok(None) };

    // Verify block_id matches the returned header
    match block_id {
        BlockId::Number(BlockNumberOrTag::Number(num)) => {
            ensure!(
                header.number == num,
                "Header number mismatch: requested {}, got {}",
                num,
                header.number
            );
        }
        BlockId::Hash(hash) => {
            ensure!(
                header.hash == hash.block_hash,
                "Header hash mismatch: requested {:?}, got {:?}",
                hash.block_hash,
                header.hash
            );
        }
        _ => {}
    }

    if verify_hash {
        ensure!(
            header.hash_slow() == header.hash,
            "Header hash mismatch: expected {:?}, computed {:?}",
            header.hash,
            header.hash_slow()
        );
    }

    Ok(Some(header))
}

/// Shared single-attempt `mega_getBlockWitness` transport: one RPC round trip, returning
/// the still-encoded wire string plus the round-trip time for the success trace. Decoding
/// lives in [`decode_witness_wire`], run by the retry loop's finalize step *outside* the
/// attempt window — CPU-bound decode must neither burn the rotation reserve nor be blamed
/// on the provider as a stall.
async fn fetch_witness_wire(
    provider: &RootProvider,
    number: u64,
    hash: B256,
) -> Result<(String, u128)> {
    let keys = WitnessRequestKeys { block_number: U64::from(number), block_hash: hash };
    let request_start = Instant::now();
    let encoded: String = provider
        .client()
        .request("mega_getBlockWitness", (keys,))
        .await
        .map_err(|e| eyre!("mega_getBlockWitness failed for block {number}: {e}"))?;
    Ok((encoded, request_start.elapsed().as_millis()))
}

/// [`fetch_witness_wire`]'s finalize half: the caller-chosen decoder on the blocking pool
/// (zstd + bincode over a multi-MB payload is CPU-bound), then the per-endpoint success
/// trace. A decode failure is a corrupt payload from this provider — the retry loop
/// records it as the provider's `Error` and rotates, exactly like a transport error.
async fn decode_witness_wire<T: Send + 'static>(
    wire: (String, u128),
    provider_label: &str,
    number: u64,
    hash: B256,
    decode: fn(&str) -> std::result::Result<T, crate::WitnessDecodingError>,
    trace_msg: &'static str,
) -> Result<T> {
    let (encoded, request_ms) = wire;
    let decode_start = Instant::now();
    let result = tokio::task::spawn_blocking(move || -> Result<T> {
        decode(&encoded).map_err(|e| eyre!("failed to decode witness response: {e}"))
    })
    .await
    .context("decode task panicked")??;

    // Per-endpoint success trace: names the serving endpoint and splits the RPC round trip from the
    // CPU-bound decode, so a slow witness fetch can be attributed to the right fallback endpoint.
    trace!(
        block_number = number,
        %hash,
        provider = %provider_label,
        request_ms = request_ms as u64,
        decode_ms = decode_start.elapsed().as_millis() as u64,
        "{trace_msg}",
    );

    Ok(result)
}

/// [`RpcClient::get_block_with_deadline`]'s finalize half: [`verify_block_integrity`] on the
/// blocking pool (per-transaction ECDSA recovery plus a re-encode of every envelope is
/// CPU-bound over a full block), handing the block back untouched on success.
///
/// A failure here is an integrity failure from this provider — the retry loop records it as
/// that provider's `Error` and rotates, exactly like a transport error. A panic inside
/// [`verify_block_integrity`] is folded into that same path rather than unwinding the caller,
/// matching [`decode_witness_wire`]: both turn provider-supplied bytes into typed values, so a
/// panic there says this provider's data is bad and rotating is the useful answer (under a
/// `None` deadline that retries forever). This is deliberately the opposite of the chain
/// advancer, where a store panic stays fatal because it means the persistence layer is corrupt
/// and every later block would build on it.
async fn verify_block_on_blocking_pool(block: Block<Transaction>) -> Result<Block<Transaction>> {
    tokio::task::spawn_blocking(move || -> Result<Block<Transaction>> {
        verify_block_integrity(&block)?;
        Ok(block)
    })
    .await
    .context("block verification task panicked")?
}

/// Verifies structural integrity of a block fetched from RPC.
///
/// Checks:
/// 1. **Block Hash**: Verifies the block hash matches the computed hash from the header
/// 2. **Transaction Hashes**: For each transaction, verifies that the transaction hash matches its
///    computed hash
/// 3. **Transaction Signers**: Recovers and verifies the signer for each transaction matches the
///    claimed `from` address
/// 4. **Transactions Root**: Computes the Merkle root of all transactions and verifies it matches
///    the `transactions_root` in the block header
fn verify_block_integrity(block: &Block<Transaction>) -> Result<()> {
    use alloy_consensus::transaction::{Recovered, SignerRecoverable};
    use alloy_rpc_types_eth::BlockTransactions;
    use alloy_trie::root::ordered_trie_root_with_encoder;
    use op_alloy_network::{TransactionResponse, eip2718::Encodable2718};

    // Verify block hash matches the computed hash from header
    ensure!(
        block.header.hash_slow() == block.header.hash,
        "Block hash mismatch: expected {:?}, computed {:?}",
        block.header.hash,
        block.header.hash_slow()
    );

    // Verify transaction hashes and transactions root
    if let BlockTransactions::Full(ref transactions) = block.transactions {
        // The RPC `hash` field seeds the envelope's cached hash, so it is only trusted once keccak
        // of the envelope's own encoding reproduces it; the same bytes then feed the ordered trie
        // for the transactions-root check.
        let mut encoded_txs = Vec::with_capacity(transactions.len());
        for tx in transactions {
            // The op and eth RPC wrappers both expose `inner`; under them sits the consensus
            // envelope paired with the signer the provider claims.
            let recovered_tx: &Recovered<_> = &tx.inner.inner;
            let tx_envelope = recovered_tx.inner();
            let encoded = tx_envelope.encoded_2718();
            let computed_hash = keccak256(&encoded);
            ensure!(
                computed_hash == *tx_envelope.hash(),
                "Transaction hash mismatch: expected {:?}, computed {:?}",
                tx_envelope.hash(),
                computed_hash
            );

            let recovered_signer = tx_envelope
                .recover_signer()
                .map_err(|err| eyre!("Failed to recover signer: {}", err))?;

            ensure!(
                recovered_signer == tx.from(),
                "Transaction signer mismatch: expected {:?}, got {:?}",
                tx.from(),
                recovered_signer
            );
            encoded_txs.push(encoded);
        }

        let computed_tx_root = ordered_trie_root_with_encoder(&encoded_txs, |tx_bytes, buf| {
            buf.extend_from_slice(tx_bytes)
        });
        ensure!(
            computed_tx_root == block.header.transactions_root,
            "Transactions root mismatch: expected {:?}, computed {:?}",
            block.header.transactions_root,
            computed_tx_root
        );
    }

    Ok(())
}

#[cfg(test)]
mod tests;
