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

use std::{
    collections::HashMap,
    pin::Pin,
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

/// Error returned by the `_with_deadline` RPC methods when a caller-supplied
/// deadline elapses before any provider succeeds.
///
/// The retry loop checks the deadline before each round and clamps inter-round
/// sleeps to not overshoot it, so the observed wall-clock of this error stays
/// within a small jitter of the requested deadline.
#[derive(Debug, thiserror::Error)]
pub struct RpcDeadlineExceeded {
    /// The RPC method whose retry loop was aborted.
    pub method: RpcMethod,
    /// Wall-clock time from the first attempt to the deadline firing.
    pub elapsed: Duration,
}

impl std::fmt::Display for RpcDeadlineExceeded {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "RPC call for {} exceeded deadline after {:?}",
            self.method.as_str(),
            self.elapsed
        )
    }
}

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
    /// With `deadline = Some(d)`, each attempt uses `min(per_attempt_timeout, d - now)`.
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

/// Boxed, `'static` future returned by `call()` closures.
type BoxFuture<T> = Pin<Box<dyn std::future::Future<Output = T> + Send + 'static>>;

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
        self.call_with_finish(method, deadline, best_effort, f, |v| Box::pin(async move { Ok(v) }))
            .await
    }

    /// Data-path funnel into [`round_robin_probe`] — every data method's provider rotation,
    /// concurrency, and attempt-cap policy is assembled here and nowhere else. The witness path
    /// has its own funnel in [`Self::witness_round_robin`].
    async fn call_data_probe<W: Send + 'static, T: Send + 'static, FFin>(
        &self,
        method: RpcMethod,
        deadline: Option<Instant>,
        best_effort: bool,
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
            AttemptCap::Fixed(self.config.per_attempt_timeout),
            self.next_data_rr_start(),
            method,
            self.config.metrics.as_ref(),
            deadline,
            best_effort,
            |provider, _provider_label| f(provider.clone()),
            |v, _provider_label| finish(v),
        )
        .await
    }

    /// [`Self::call_with_deadline_at`] with the retry loop's *finalize* step exposed: `f` runs
    /// under the per-attempt window, `finish` after it, bounded by the deadline alone. Post-
    /// transport CPU work belongs in `finish` so it neither burns the rotation reserve nor
    /// reads as a provider stall, while a failure there still counts as that provider's error
    /// and rotates.
    async fn call_with_finish<W: Send + 'static, T: Send + 'static>(
        &self,
        method: RpcMethod,
        deadline: Option<Instant>,
        best_effort: bool,
        f: impl Fn(RootProvider<Optimism>) -> BoxFuture<Result<W>>,
        finish: impl Fn(W) -> BoxFuture<Result<T>>,
    ) -> std::result::Result<T, RpcDeadlineExceeded> {
        self.call_data_probe(method, deadline, best_effort, f, |v| {
            let fut = finish(v);
            async move { fut.await.map(Some) }
        })
        .await
        .map(|opt| opt.expect("call_with_finish always wraps values in Some"))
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

    /// Like [`Self::get_header`], except that a block every configured data endpoint answers
    /// `null` for is `None` instead of a failure to retry.
    ///
    /// See [`Self::find_header_with_deadline`] for the multi-provider `null` and transient-error
    /// invariant; with no deadline, transport, RPC, and verification failures retry forever until
    /// a provider returns a verified header or every provider has confirmed `null`.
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
    /// Starting from [`Self::next_data_rr_start`], probes each configured data provider at most
    /// once for a `null` answer with **zero backoff sleep** between `null` responses so a lagging
    /// replica cannot cause a false `Ok(None)` on fresh tip blocks:
    /// - As soon as any provider returns a valid (and, if `verify_hash`, hash-verified) header,
    ///   returns `Ok(Some(header))` immediately.
    /// - A provider answering `null` (`Ok(None)`) is marked settled and skipped in any later retry
    ///   rounds; the loop advances immediately (zero backoff sleep) to the remaining unsettled
    ///   providers.
    /// - Transport, RPC, per-attempt timeout, and header-verification failures leave that provider
    ///   unsettled and are retried across rounds with round-level backoff up to `deadline`.
    /// - `Ok(None)` is returned **only** once every configured data provider has answered `null` (1
    ///   call when `N == 1`, exact `N` calls with zero backoff when all `N` providers answer
    ///   `null`).
    /// - If `deadline` expires while any provider remains unsettled (still failing transiently),
    ///   returns `Err(RpcDeadlineExceeded)` rather than misclassifying a transient error as an
    ///   authoritative `null`.
    pub async fn find_header_with_deadline(
        &self,
        block_id: BlockId,
        verify_hash: bool,
        deadline: Option<Instant>,
    ) -> std::result::Result<Option<Header>, RpcDeadlineExceeded> {
        self.call_data_probe(
            RpcMethod::EthGetHeader,
            deadline,
            false,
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

    /// Gets the transaction by hash and returns its containing block hash. Retries forever.
    ///
    /// Returns `Ok(None)` when every configured data provider confirms the tx is not found, or
    /// `Err` when every provider has settled with no mined copy and at least one reported the tx
    /// as pending (missing `block_hash` or `transaction_index`). See
    /// [`Self::get_transaction_by_hash_with_deadline`] for the multi-provider probe and
    /// transient-error invariant.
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
    /// Starting from [`Self::next_data_rr_start`], probes each configured data provider at most
    /// once for a `null` or unmined (pending) answer with **zero backoff sleep** so a lagging
    /// replica cannot cause a false not-found or pending result on a freshly mined transaction:
    /// - As soon as any provider returns a mined transaction (both `block_hash` and
    ///   `transaction_index` present), returns `Ok(Ok(Some((tx, block_hash))))` immediately.
    /// - A provider answering `null` (`Ok(None)`) or an unmined/pending transaction
    ///   (`block_hash.is_none() || transaction_index.is_none()`) is marked settled and skipped in
    ///   any later retry rounds; the loop advances immediately (zero backoff sleep) to the
    ///   remaining unsettled providers.
    /// - Transport, RPC, and per-attempt timeout failures leave that provider unsettled and are
    ///   retried across rounds with round-level backoff up to `deadline`.
    /// - Once **every** configured data provider has settled with no mined copy (exact `N` calls
    ///   with zero backoff when all `N` answer `null`/pending): returns `Ok(Err(..))` if any
    ///   provider reported the transaction as pending, else `Ok(Ok(None))`.
    /// - If `deadline` expires while any provider remains unsettled (still failing transiently),
    ///   returns `Err(RpcDeadlineExceeded)` rather than misclassifying a transient error as an
    ///   authoritative not-found or pending result.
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
                false,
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

/// Emits a tracing event at `warn!` or `debug!` depending on a runtime flag.
///
/// Used by the retry loop to escalate DEBUG → WARN after `WARN_AT_ROUND` without
/// duplicating every log call. The level ends up baked into a static `Metadata`
/// inside the expanded `tracing::warn!` / `tracing::debug!` calls, so the filter
/// short-circuit still works per-branch.
macro_rules! log_at {
    ($warn_level:expr, $($args:tt)*) => {
        if $warn_level {
            ::tracing::warn!($($args)*);
        } else {
            ::tracing::debug!($($args)*);
        }
    };
}

/// Derives a bounded, credential-free, per-endpoint metric/log label from an endpoint URL and its
/// index in the configured list.
///
/// Format is `{idx}:{host}`: the host (with port) stays human-readable, while the index keeps two
/// endpoints that share an authority (same SaaS host, different path or credentials) distinct — so
/// the per-endpoint metric split holds instead of aggregating them — and also encodes primary (0)
/// vs failover (1+). Any `user:pass@` userinfo is stripped so endpoint credentials never leak into
/// labels or logs; cardinality is bounded because the endpoint list is operator-configured. Falls
/// back to `provider_{idx}` when no host can be extracted (unreachable for the validated URLs the
/// constructor accepts, but kept total).
fn endpoint_label(url: &str, idx: usize) -> Arc<str> {
    let after_scheme = url.split_once("://").map_or(url, |(_, rest)| rest);
    let authority = after_scheme.split(['/', '?', '#']).next().unwrap_or("");
    let host = authority.rsplit_once('@').map_or(authority, |(_, host)| host);
    if host.is_empty() {
        Arc::from(format!("provider_{idx}"))
    } else {
        Arc::from(format!("{idx}:{host}"))
    }
}

/// Where a deadline-bound logical call's budget ran out, for the give-up WARN in
/// `round_robin_with_backoff`. Fields appear only on the phases that measured them, so
/// "not applicable" stays distinguishable from a genuinely zero measurement in the log.
enum GiveUpPhase<'a> {
    /// The deadline had already passed before the next attempt could start.
    BeforeAttempt,
    /// The deadline elapsed while still queued for a concurrency permit, so no provider was
    /// ever contacted — the loss is queue wait behind our own cap, not endpoint latency.
    PermitWaitClamped { permit_wait: Duration },
    /// The running attempt was cut because the deadline elapsed alongside it;
    /// `permit_wait` / `attempt` split the lost hop into queue wait vs call time.
    AttemptClamped { provider: &'a str, permit_wait: Duration, attempt: Duration },
    /// Every provider failed the round and no budget remains for the backoff sleep.
    BeforeBackoff,
}

impl GiveUpPhase<'_> {
    /// Stable `phase` label for the give-up WARN.
    fn as_str(&self) -> &'static str {
        match self {
            GiveUpPhase::BeforeAttempt => "before_attempt",
            GiveUpPhase::PermitWaitClamped { .. } => "permit_wait_clamped",
            GiveUpPhase::AttemptClamped { .. } => "attempt_clamped",
            GiveUpPhase::BeforeBackoff => "before_backoff",
        }
    }
}

/// Per-attempt time-cap policy for [`round_robin_with_backoff`].
enum AttemptCap {
    /// Every attempt gets `min(cap, remaining budget)` — the general shape: the cap detects
    /// a stalled provider, and near the deadline an attempt may use everything left.
    Fixed(Duration),
    /// Deadline-bound attempts get `min(ceiling, remaining / 2)`, recomputed when the
    /// attempt starts — after any permit wait — but only while the round still has an
    /// untried provider to rotate to: the reserve exists to buy exactly that rotation.
    /// The round's last hop, and every hop of a single-provider chain, takes the
    /// remainder whole under the ceiling instead — there is nothing left to reserve for,
    /// and condemning a slow-but-honest transfer would buy nothing. The halving also
    /// yields once half the remainder drops below [`MIN_RESERVE_HALF_ATTEMPT`] (a window
    /// that small buys no useful follow-up hop). Without a deadline the ceiling alone
    /// applies.
    ReserveHalf { ceiling: Duration },
}

/// Smallest attempt window worth reserving budget past: below this a witness round trip
/// cannot complete anyway, so [`AttemptCap::ReserveHalf`] hands the tail to one final
/// attempt instead of splitting it into unwinnable micro-attempts.
const MIN_RESERVE_HALF_ATTEMPT: Duration = Duration::from_millis(25);

/// Runs a round-robin RPC call with round-level exponential backoff and an optional deadline.
///
/// Non-nullable wrapper around [`round_robin_probe`] for callers where every `Ok` ends the call
/// (used by [`RpcClient::witness_round_robin`] and unit tests; data methods funnel through
/// [`RpcClient::call_data_probe`]).
#[allow(clippy::too_many_arguments)]
async fn round_robin_with_backoff<N, W, T>(
    providers: &[RootProvider<N>],
    provider_labels: &[Arc<str>],
    semaphore: &Semaphore,
    policy: &BackoffPolicy,
    attempt_cap: AttemptCap,
    rr_start: usize,
    method: RpcMethod,
    metrics: Option<&Arc<dyn RpcMetrics>>,
    deadline: Option<Instant>,
    best_effort: bool,
    f: impl Fn(RootProvider<N>, Arc<str>) -> BoxFuture<Result<W>>,
    finish: impl Fn(W, Arc<str>) -> BoxFuture<Result<T>>,
) -> std::result::Result<T, RpcDeadlineExceeded>
where
    N: alloy_provider::Network,
    W: Send + 'static,
    T: Send + 'static,
{
    round_robin_probe(
        providers,
        provider_labels,
        semaphore,
        policy,
        attempt_cap,
        rr_start,
        method,
        metrics,
        deadline,
        best_effort,
        f,
        |w, label| {
            let fut = finish(w, label);
            async move { fut.await.map(Some) }
        },
    )
    .await
    .map(|opt| opt.expect("round_robin_with_backoff always wraps values in Some"))
}

/// Core multi-provider retry primitive backing both [`round_robin_with_backoff`] (every `Ok`
/// returns `Some`) and nullable/probe lookups such as [`RpcClient::find_header_with_deadline`]
/// and [`RpcClient::get_transaction_by_hash_with_deadline`].
///
/// Each round attempts every still-unsettled provider once in round-robin starting at `rr_start`:
/// - `Ok(Some(v))` ends the call immediately with `Ok(Some(v))`.
/// - `Ok(None)` records [`RpcAttemptOutcome::Success`] (no retry metric, no backoff sleep), settles
///   that provider slot so later rounds skip it, and advances immediately to the remaining
///   unsettled providers; once every provider has answered `Ok(None)`, the call returns `Ok(None)`
///   without sleeping.
/// - Transient errors and per-attempt timeouts leave the provider slot unsettled and retry across
///   rounds with round-level exponential backoff (capped at `policy.max`, with jitter up to 50%) up
///   to `deadline`, so a transient failure on one provider is never misclassified as an
///   authoritative `None`.
///
/// When `deadline` is `Some`, the loop returns [`RpcDeadlineExceeded`] once the deadline elapses,
/// and clamps each permit wait, attempt, and inter-round sleep so none of them overshoots it.
/// When `deadline` is `None`, retry is unbounded — the function never returns an error.
///
/// `providers`/`provider_labels` may be parallel slices of the caller's full configured list;
/// attempts are identified in logs and errors by their label alone, which bakes in the endpoint's
/// index in the full list at construction, so slicing never misattributes an attempt.
// 12-argument retry primitive. Each field plays a distinct role (providers, their metric/log
// labels, concurrency, backoff policy, per-attempt cap policy, starting provider, method label,
// metrics sink, deadline, give-up disposition, windowed per-attempt closure, finalize closure)
// and bundling them into a struct would be ceremony without encapsulation — there are only two
// production callers (`call_data_probe` and `round_robin_with_backoff`). Prefer clarity at the
// definition over fewer commas at the call. `provider_labels` is parallel to `providers` by
// index. `f` runs under the attempt window; `finish` runs after it (bounded by the deadline
// alone): post-transport CPU work — the witness light decode or block verification — must neither
// burn the rotation reserve nor read as a provider stall, while its failure still counts as the
// provider's `Error` so corrupt-payload rotation is preserved.
#[allow(clippy::too_many_arguments)]
async fn round_robin_probe<N, W, T, FFin>(
    providers: &[RootProvider<N>],
    provider_labels: &[Arc<str>],
    semaphore: &Semaphore,
    policy: &BackoffPolicy,
    attempt_cap: AttemptCap,
    rr_start: usize,
    method: RpcMethod,
    metrics: Option<&Arc<dyn RpcMetrics>>,
    deadline: Option<Instant>,
    best_effort: bool,
    f: impl Fn(RootProvider<N>, Arc<str>) -> BoxFuture<Result<W>>,
    finish: impl Fn(W, Arc<str>) -> FFin,
) -> std::result::Result<Option<T>, RpcDeadlineExceeded>
where
    N: alloy_provider::Network,
    W: Send + 'static,
    T: Send + 'static,
    FFin: std::future::Future<Output = Result<Option<T>>> + Send,
{
    debug_assert_eq!(
        providers.len(),
        provider_labels.len(),
        "provider_labels must be parallel to providers (indexed by the same slot)",
    );
    debug_assert!(!providers.is_empty(), "providers must be non-empty");

    /// Round index from which retry logs escalate DEBUG → WARN. Short blips typically resolve
    /// within the first few rounds (with `initial=500ms, max=30s` defaults that's rounds 0/1/2
    /// sleeping 500/1000/2000 ms + jitter, so cumulative 3.5–5.25 s before a round-3 WARN).
    /// Only sustained failures past that reach operator-visible WARN.
    const WARN_AT_ROUND: u32 = 3;

    let n = providers.len();
    // Provider slots that already answered `Ok(None)` are settled and skipped on later rounds.
    // Allocated lazily on the first non-final `Ok(None)` so non-nullable calls and `n == 1`
    // fast-paths incur zero heap allocation.
    let mut answered_not_found: Option<Vec<bool>> = None;
    let mut unresolved = n;
    let mut backoff = policy.schedule();
    let mut round = 0u32;
    let call_start = Instant::now();
    // Records the logical-call deadline give-up (once) and builds the typed error. Called
    // from every site that abandons the call on a blown deadline, so the "request timed
    // out" metric and the returned error stay in lockstep.
    let record_deadline = |phase: GiveUpPhase<'_>, round: u32| -> RpcDeadlineExceeded {
        let elapsed = call_start.elapsed();
        if let Some(m) = metrics {
            m.on_rpc_deadline_exceeded(method, elapsed.as_secs_f64());
        }
        let (provider, permit_wait, attempt) = match &phase {
            GiveUpPhase::BeforeAttempt | GiveUpPhase::BeforeBackoff => (None, None, None),
            GiveUpPhase::PermitWaitClamped { permit_wait } => (None, Some(*permit_wait), None),
            GiveUpPhase::AttemptClamped { provider, permit_wait, attempt } => {
                (Some(*provider), Some(*permit_wait), Some(*attempt))
            }
        };
        // tracing skips `None`-valued fields, so each phase logs exactly its own field set.
        // Best-effort callers degrade the failure themselves, so their give-up is not the
        // operator-paging signal — it logs at debug while the metric above still fires.
        log_at!(
            !best_effort,
            method = method.as_str(),
            phase = phase.as_str(),
            provider,
            round,
            elapsed_ms = elapsed.as_millis() as u64,
            permit_wait_ms = permit_wait.map(|d| d.as_millis() as u64),
            attempt_ms = attempt.map(|d| d.as_millis() as u64),
            "RPC logical call gave up on its deadline",
        );
        RpcDeadlineExceeded { method, elapsed }
    };

    loop {
        // Last error observed in this round. Used for the round-summary log at the bottom so
        // the per-provider error detail is not lost when we skip the "trying next" log for the
        // final provider (see below).
        let mut last_err: Option<eyre::Error> = None;
        // First few rounds are DEBUG — a transient blip shouldn't page anyone. After the
        // threshold the same logs escalate to WARN so sustained failures surface to ops.
        let warn_level = round >= WARN_AT_ROUND;
        // Exact count of still-unsettled providers remaining to try in this round.
        let mut remaining_in_round = unresolved;

        for offset in 0..n {
            let slot = (rr_start + offset) % n;
            if answered_not_found.as_ref().is_some_and(|done| done[slot]) {
                continue;
            }
            remaining_in_round -= 1;

            let queued = Instant::now();
            // Bail before eating the next permit if the deadline already fired — avoids
            // queueing behind the semaphore just to immediately bail.
            if let Some(d) = deadline &&
                queued >= d
            {
                return Err(record_deadline(GiveUpPhase::BeforeAttempt, round));
            }
            let provider_label: &str = &provider_labels[slot];
            // The wait sits inside the caller's deadline (metering rationale:
            // `RpcMetrics::on_rpc_permit_wait`), so the acquire is clamped to it — on a
            // saturated semaphore the whole budget can die queued right here. A cut-short
            // wait still records its sample; dropping it would censor the histogram exactly
            // when the queue is at its worst.
            let acquired = match deadline {
                Some(d) => tokio::time::timeout_at(d.into(), semaphore.acquire()).await,
                None => Ok(semaphore.acquire().await),
            };
            let permit_wait = queued.elapsed();
            if let Some(m) = metrics {
                m.on_rpc_permit_wait(method, permit_wait.as_secs_f64());
            }
            let permit = match acquired {
                Ok(acquire_result) => acquire_result.expect("semaphore closed unexpectedly"),
                Err(_) => {
                    return Err(record_deadline(
                        GiveUpPhase::PermitWaitClamped { permit_wait },
                        round,
                    ));
                }
            };
            // Per-attempt timing: record each provider call individually so histograms
            // and success/error counters reflect what actually happened in the retry loop
            // rather than always showing "success" with the cumulative logical-call time.
            let attempt_start = Instant::now();
            // Bound every attempt by the cap policy — applied even with `deadline = None`
            // so a provider that accepts the TCP connection but never replies cannot wedge
            // the retry loop. With `deadline = Some(d)` the window is further clamped so we
            // never sleep past the caller's budget; `ReserveHalf` recomputes its halving
            // here, post-permit, so queue time already spent cannot inflate the window.
            let attempt_timeout = match (deadline, &attempt_cap) {
                (None, AttemptCap::Fixed(cap) | AttemptCap::ReserveHalf { ceiling: cap }) => *cap,
                (Some(d), AttemptCap::Fixed(cap)) => {
                    d.saturating_duration_since(Instant::now()).min(*cap)
                }
                (Some(d), AttemptCap::ReserveHalf { ceiling }) => {
                    let remaining = d.saturating_duration_since(Instant::now());
                    let half = remaining / 2;
                    // Halve only while this round still has an untried provider — the
                    // reserve exists to buy exactly that rotation, and only while the
                    // reserved window stays useful (>= MIN_RESERVE_HALF_ATTEMPT). The
                    // round's last hop — and every hop of a single-provider chain — takes
                    // the remainder whole instead: there is no rotation left to reserve
                    // for, and condemning a slow-but-honest transfer would buy nothing.
                    // The ceiling still bounds every window, which is what cuts the
                    // incident-shaped stall on a full stage and keeps a retry round
                    // reachable there.
                    let has_untried_provider = remaining_in_round > 0;
                    if has_untried_provider && half >= MIN_RESERVE_HALF_ATTEMPT {
                        half
                    } else {
                        remaining
                    }
                    .min(*ceiling)
                }
            };
            // Classify the attempt into a value or a (typed error, reason) pair, so the failure
            // reason — a returned error vs a per-attempt stall — survives to the metrics and logs.
            let attempt: std::result::Result<Option<T>, (eyre::Error, RpcAttemptOutcome)> =
                match tokio::time::timeout(
                    attempt_timeout,
                    f(providers[slot].clone(), Arc::clone(&provider_labels[slot])),
                )
                .await
                {
                    // Transport succeeded inside the window; finalize outside it, bounded
                    // by the caller's deadline alone. A finalize that outruns the deadline
                    // classifies as `Timeout` and the deadline check below reclassifies it
                    // to `DeadlineClamped` — the abandoned blocking decode finishes in the
                    // background (it cannot be cancelled), the same accepted trade as the
                    // R2 decode.
                    Ok(Ok(wire)) => {
                        let fin = finish(wire, Arc::clone(&provider_labels[slot]));
                        let fin = match deadline {
                            Some(d) => tokio::time::timeout_at(d.into(), fin).await,
                            None => Ok(fin.await),
                        };
                        match fin {
                            Ok(Ok(v)) => Ok(v),
                            Ok(Err(e)) => Err((e, RpcAttemptOutcome::Error)),
                            Err(_) => Err((
                                eyre!(
                                    "{} finalize for provider {} outran the caller's deadline",
                                    method.as_str(),
                                    provider_label,
                                ),
                                RpcAttemptOutcome::Timeout,
                            )),
                        }
                    }
                    Ok(Err(e)) => Err((e, RpcAttemptOutcome::Error)),
                    Err(_) => Err((
                        eyre!(
                            "{} attempt against provider {} timed out after {:?} (per_attempt_timeout)",
                            method.as_str(),
                            provider_label,
                            attempt_timeout,
                        ),
                        RpcAttemptOutcome::Timeout,
                    )),
                };
            let attempt_elapsed = attempt_start.elapsed();
            drop(permit);

            let (err, mut outcome) = match attempt {
                Ok(Some(v)) => {
                    if let Some(m) = metrics {
                        m.on_rpc_attempt(
                            method,
                            provider_label,
                            RpcAttemptOutcome::Success,
                            attempt_elapsed.as_secs_f64(),
                        );
                    }
                    return Ok(Some(v));
                }
                Ok(None) => {
                    if let Some(m) = metrics {
                        m.on_rpc_attempt(
                            method,
                            provider_label,
                            RpcAttemptOutcome::Success,
                            attempt_elapsed.as_secs_f64(),
                        );
                    }
                    unresolved -= 1;
                    if unresolved == 0 {
                        return Ok(None);
                    }
                    answered_not_found.get_or_insert_with(|| vec![false; n])[slot] = true;
                    trace!(
                        method = method.as_str(),
                        provider = %provider_label,
                        round,
                        remaining = unresolved,
                        "RPC provider returned null/unmined, probing remaining providers",
                    );
                    continue;
                }
                Err(pair) => pair,
            };

            // A per-attempt timeout that also blew the overall deadline is deadline pressure,
            // not a provider stall (see `RpcAttemptOutcome::DeadlineClamped`); reclassify
            // before the single recording site below.
            if outcome == RpcAttemptOutcome::Timeout &&
                let Some(d) = deadline &&
                Instant::now() >= d
            {
                outcome = RpcAttemptOutcome::DeadlineClamped;
            }

            // Record the failed attempt against its endpoint with the reason (error vs a genuine
            // stall vs an attempt the caller's deadline cut short).
            if let Some(m) = metrics {
                m.on_rpc_attempt(method, provider_label, outcome, attempt_elapsed.as_secs_f64());
            }

            if outcome == RpcAttemptOutcome::DeadlineClamped {
                return Err(record_deadline(
                    GiveUpPhase::AttemptClamped {
                        provider: provider_label,
                        permit_wait,
                        attempt: attempt_elapsed,
                    },
                    round,
                ));
            }

            if outcome == RpcAttemptOutcome::Timeout {
                // Stalled but budget remains. Always WARN, regardless of round — a stalled
                // provider (TCP-accept-no-reply) is the failure mode this guard exists to catch,
                // and ops need to see it on round 0 instead of waiting for the round-3 escalation.
                warn!(
                    method = method.as_str(),
                    provider = %provider_label,
                    round,
                    attempt_timeout_ms = attempt_timeout.as_millis() as u64,
                    "RPC provider stalled past per-attempt timeout, rotating",
                );
            }

            // Transient failure with budget left → count the retry and rotate to the next provider.
            if let Some(m) = metrics {
                m.on_rpc_retry(method);
            }
            // Log "trying next" only for a returned error with another unsettled provider in this
            // round: a stall already logged its own WARN above, and the last provider's error is
            // carried into the round-summary log below.
            let has_next = remaining_in_round > 0;
            if has_next && outcome != RpcAttemptOutcome::Timeout {
                log_at!(
                    warn_level,
                    method = method.as_str(),
                    provider = %provider_label,
                    round,
                    error = %err,
                    "RPC provider failed, trying next",
                );
            }
            last_err = Some(err);
        }

        // Every still-unsettled provider in this round failed — summarize with the last error +
        // sleep before retrying only the unsettled providers.
        // `last_err` is always `Some` here: any round where every unsettled provider answered
        // `Ok(None)` drops `unresolved` to 0 and returns `Ok(None)` inside the loop above.
        let last_err = last_err.expect("last_err set when every unsettled provider failed");
        let mut sleep_ms = backoff.next_sleep_ms();
        // Clamp the sleep so it doesn't overshoot the caller's deadline — if no time is
        // left we bail immediately rather than sleeping past the deadline and then bailing.
        if let Some(d) = deadline {
            let remaining_ms = d.saturating_duration_since(Instant::now()).as_millis() as u64;
            if remaining_ms == 0 {
                return Err(record_deadline(GiveUpPhase::BeforeBackoff, round));
            }
            // Half of what is left, not all of it: a sleep that swallows the remainder
            // wakes exactly at the deadline and forfeits the retry it was sleeping for.
            sleep_ms = sleep_ms.min((remaining_ms / 2).max(1));
        }
        log_at!(
            warn_level,
            method = method.as_str(),
            round,
            providers = unresolved,
            sleep_ms,
            error = %last_err,
            "All providers failed this round, backing off",
        );
        tokio::time::sleep(std::time::Duration::from_millis(sleep_ms)).await;
        round += 1;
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
