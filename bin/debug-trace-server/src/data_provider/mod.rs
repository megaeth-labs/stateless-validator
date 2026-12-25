//! Data Provider for Block Data Fetching
//!
//! This module provides a data provider that fetches block data required by the
//! debug/trace RPC methods from multiple sources:
//!
//! 1. **Local Database** (fast) - Local DB for pre-fetched blocks (if configured)
//! 2. **Remote RPC** (slower) - Upstream RPC endpoints as fallback
//!
//! Within the RPC fallback, the witness stage first probes a configured R2 bucket for every
//! fetch (see [`fetch_witness`]), then routes the RPC chain by block age (see
//! [`WitnessFetchConfig`]): blocks fewer than `local_window` blocks below the local tip use
//! the full witness endpoint chain (internal generator first), while historical blocks — at
//! least `local_window` below, which the generator has long pruned — skip the generator and
//! go straight to the remaining endpoints.
//!
//! # Features
//! - **Single-flight request coalescing**: concurrent callers for the same block hash share one
//!   in-flight fetch via [`futures::future::Shared`]; the result is handed out as `Arc<BlockData>`
//!   so the hot path is a refcount bump, not a deep clone.
//! - **Single deadline per request**: the RPC handler mints one wall-clock deadline via
//!   [`DataProvider::fetch_deadline`] and threads it through the full pipeline (tag resolution,
//!   canonical-hash resolution, header, witness, block, contracts). The witness stage gets a
//!   tighter sub-deadline for blocks at or below the local tip. No more nested
//!   `tokio::time::timeout` wrappers.
//! - **Contract bytecode resolution**: checks [`ContractCache`] (memory → redb), falls back to a
//!   parallel + verified `RpcClient::get_codes_with_deadline` fetch on miss.
//!
//! # Note
//! Response caching is handled at the HTTP layer by `ResponseCache`, not here.

use std::{
    future::Future,
    pin::Pin,
    sync::{
        Arc, Mutex,
        atomic::{AtomicU64, Ordering},
    },
    time::{Duration, Instant},
};

use alloy_primitives::{B256, map::HashMap};
use alloy_rpc_types_eth::{Block, BlockId, BlockNumberOrTag, BlockTransactions};
use dashmap::DashMap;
use futures::{FutureExt, future::Shared};
use op_alloy_network::TransactionResponse as _;
use op_alloy_rpc_types::Transaction;
use quick_cache::sync::Cache;
use revm::state::Bytecode;
use stateless_common::{
    CodeFetchError, R2Band, RpcClient, RpcDeadlineExceeded, WitnessFetchError,
    WitnessSizeBreakdown, r2_band,
};
use stateless_core::{
    ContractStore, LightWitness, StoreResult, db::StoreError, withdrawals::MptWitness,
};
use stateless_db::ContractCache;
use tracing::{debug, error, instrument, trace, warn};

pub use crate::block_data_cache::BlockData;
use crate::{
    block_data_cache::BlockDataCache,
    metrics::{
        CacheStats, ChainSyncMetrics, DataSourceMetrics, SingleFlightMetrics, WitnessSourceMetrics,
        record_canonical_hash_resolution,
    },
    r2_witness::R2WitnessSource,
    server_db::BlockStore,
};

/// Witness-stage budget and routing-window configuration, shared by the single-flight fetch
/// futures. Whether the historical route is actually taken is derived per fetch from
/// `generator_first`, the client's endpoint count, and the local tip (see [`witness_route`]).
#[derive(Clone, Copy)]
pub(crate) struct WitnessFetchConfig {
    /// Sub-deadline applied to the witness stage for blocks above the local tip.
    pub witness_timeout: Duration,
    /// Sub-deadline for blocks at or below the local tip (clamped to `witness_timeout`).
    pub old_block_witness_timeout: Duration,
    /// Blocks at least this far below the local tip are historical and skip the internal
    /// generator endpoint (see [`DEFAULT_WITNESS_LOCAL_WINDOW`] for the rationale).
    pub local_window: u64,
    /// Whether the first witness endpoint is a declared internal generator
    /// (`--witness-generator-endpoint`) — only then may historical blocks skip it. CLI
    /// knowledge, not derivable from the client: every endpoint speaks the same witness RPC.
    pub generator_first: bool,
}

impl WitnessFetchConfig {
    /// Config with the default window, no declared generator, and the default old-block
    /// budget (the full witness budget, mirroring the unset `--witness-old-block-timeout`
    /// behavior).
    #[cfg(test)]
    pub fn with_defaults(witness_timeout_secs: u64) -> Self {
        Self {
            witness_timeout: Duration::from_secs(witness_timeout_secs),
            old_block_witness_timeout: Duration::from_secs(witness_timeout_secs),
            local_window: DEFAULT_WITNESS_LOCAL_WINDOW,
            generator_first: false,
        }
    }
}

/// The share of a request's budget held back from the admission queue for the work itself.
///
/// A free function rather than a method: it is two `Duration`s in and one out, and reaching it
/// through a `DataProvider` would make its tests stand up an RPC client and four caches to
/// assert a subtraction.
fn permit_reserve(witness_timeout: Duration, block_fetch_timeout: Duration) -> Duration {
    if witness_timeout < block_fetch_timeout { witness_timeout } else { block_fetch_timeout / 2 }
}

/// Default timeout for a user-facing witness fetch in seconds (8 seconds).
///
/// Applied as a sub-deadline on top of the outer block-fetch deadline: the witness stage
/// gets `min(block_deadline, now + witness_timeout)`. Covers the "block is near the tip and
/// the witness is still being generated upstream" case where a few seconds of waiting is
/// normal.
pub const DEFAULT_WITNESS_TIMEOUT_SECS: u64 = 8;

/// The R2 attempt's share of the remaining witness budget for blocks R2 should hold
/// (at or below the frontier band): half, so a hung R2 endpoint can never starve the RPC
/// fallback of its turn; a healthy R2 answers in a fraction of it.
const R2_WITNESS_BUDGET_DIVISOR: u32 = 2;

/// The frontier probe's much smaller share: an eighth of the remaining budget. The probe
/// is speculative — the uploader usually lags the generator and a miss is the expected
/// outcome — so degraded R2 (timing-out connects, throttling, each retried) must not be
/// able to burn half the witness stage in front of the RPC chain on every near-tip
/// request. An eighth still leaves comfortable headroom over a healthy single GET in
/// every deployed region while bounding a degraded R2's damage to a sliver of the stage.
const R2_FRONTIER_BUDGET_DIVISOR: u32 = 8;

/// Default local-tip window (in blocks): witnesses at least this far below the local tip are
/// historical and skip the internal generator endpoint (see [`witness_route`]).
///
/// Matches the witness generator's default deployed local retention (`BACKUP=4096`): blocks
/// at least this far below the tip are guaranteed misses on the internal generator endpoint,
/// so probing it first only burns a failover round trip.
pub const DEFAULT_WITNESS_LOCAL_WINDOW: u64 = 4096;

/// Default deadline for the full block-fetch pipeline (header + witness + block + contracts)
/// in seconds (13 seconds).
///
/// The RPC client's retry loop is deadline-aware: `RpcClient::*_with_deadline` methods return
/// [`RpcDeadlineExceeded`] once the deadline fires, so a request for a nonexistent block
/// surfaces quickly instead of hanging. This is the full budget for one user-facing RPC
/// request — every upstream fetch on the way to serving the response shares it.
pub const DEFAULT_BLOCK_FETCH_TIMEOUT_SECS: u64 = 13;

/// Default capacity (entries) of the in-memory canonical-hash memo. An entry is one
/// `u64 → B256` binding (~80 bytes with cache overhead), and the memo fills lazily, so a
/// generous cap costs nothing until a deep historical scan actually uses it — full, it
/// covers a full-history crawl's working set many times over.
pub const DEFAULT_CANONICAL_HASH_MEMO_CAPACITY: u64 = 8_000_000;

/// Entry cap for the immutable `block_hash → block_number` cache used by
/// [`DataProvider::verify_canonical_hash`]. Bounded independently of
/// [`DEFAULT_CANONICAL_HASH_MEMO_CAPACITY`] while still respecting smaller memo capacities.
const MAX_BLOCK_HASH_TO_NUMBER_CAPACITY: usize = 65_536;

/// Minimum depth below the observed tip before an upstream-resolved number → hash binding
/// may be memoized. A memoized binding is served without re-checking upstream for as long
/// as it stays cached, so this margin carries the memo's safety argument. The operating
/// assumption it encodes: **reorgs on the target chain never run deeper than this** —
/// less the slack the tip hint itself can carry after a reorg (see `tip_hint`), so the
/// effective headroom is this constant minus the deepest reorg since startup. Shallow
/// heights resolve upstream on every request instead.
///
/// In local-cache mode the assumption is additionally defended by hooks: the sync window
/// answers every height it covers before the memo is consulted, and the chain-sync
/// pipeline clears the memo on a stale reset and on any reorg at least this deep
/// (`TraceHooks` in `chain_sync`). In stateless mode there is no pipeline and the margin
/// alone is the argument — a deeper reorg would pin the orphaned hashes for the affected
/// heights until the process restarts, with nothing to detect it.
const CANONICAL_MEMO_MIN_DEPTH: u64 = 64;

/// Minimum interval between upstream tip seeds (`eth_blockNumber`), fired when neither
/// the tip hint nor the local window can decide whether a height is depth-final —
/// without one, a numeric-only client in stateless mode would never raise the hint (a
/// header cannot qualify its own height) and the memo would stay permanently empty. The
/// throttle bounds the extra upstream call to one per interval across all requests;
/// requests inside the window skip memoization for that round, and the resulting hint
/// staleness only under-estimates (blocks becoming final meanwhile stay unmemoized a
/// little longer), which is the safe direction.
const TIP_SEED_MIN_INTERVAL: Duration = Duration::from_secs(30);

/// Cap on one tip seed's upstream wait, applied on top of the request's own deadline.
/// The seed only enables future memoization — the caller's answer is already in hand —
/// so a degraded upstream must not eat the request's remaining budget retrying it.
const TIP_SEED_TIMEOUT: Duration = Duration::from_secs(1);

/// Slow stage threshold: any individual stage exceeding this triggers a warn log.
pub(crate) const SLOW_STAGE_THRESHOLD_MS: u128 = 1000;

/// Stage that ran out of time. Used only to label the typed `Timeout` error below.
#[derive(Debug, Clone, Copy)]
pub enum TimeoutStage {
    /// A witness fetch (`mega_getBlockWitness`) exceeded its stage or call deadline.
    Witness,
    /// The block-fetch pipeline as a whole exceeded its deadline.
    Block,
}

impl std::fmt::Display for TimeoutStage {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            TimeoutStage::Witness => "witness",
            TimeoutStage::Block => "block",
        })
    }
}

/// Errors returned by [`DataProvider`]'s user-facing fetch methods.
///
/// The enum classifies up-front so the RPC layer can map variants to JSON-RPC error codes
/// without string-matching. `Internal` is the catch-all for transport / decode / DB errors;
/// everything else is a deterministic "not found" or a deadline-exceeded signal caused by
/// `RpcClient`'s retry loop running out of time.
#[derive(Debug, thiserror::Error)]
pub enum DataProviderError {
    #[error("block {0} not found")]
    BlockNotFound(B256),
    #[error("transaction {0} not found")]
    TransactionNotFound(B256),
    #[error("transaction {0} is pending")]
    TransactionPending(B256),
    /// A block hash requested with EIP-1898 `requireCanonical: true` is not on the canonical chain.
    #[error("block {block_hash} at height {block_number} is not canonical")]
    NonCanonicalBlock { block_hash: B256, block_number: u64 },
    #[error("{stage} fetch exceeded deadline after {elapsed:?}")]
    Timeout { stage: TimeoutStage, elapsed: Duration },
    /// Wrapped in `Arc` so [`shared_to_result`] can clone the pointer across coalesced
    /// callers without losing the `eyre::Error` cause chain (which is the operational
    /// signal for redb / bincode / transport decode errors). `eyre::Error` itself isn't
    /// `Clone`; stringifying it would drop the "caused by" trail.
    #[error(transparent)]
    Internal(Arc<eyre::Error>),
}

impl From<eyre::Error> for DataProviderError {
    fn from(e: eyre::Error) -> Self {
        DataProviderError::Internal(Arc::new(e))
    }
}

impl From<RpcDeadlineExceeded> for DataProviderError {
    fn from(e: RpcDeadlineExceeded) -> Self {
        // Choose a stage label based on the RPC method: witness fetches produce a Witness
        // timeout, everything else (header/block/code) falls under the block-pipeline bucket.
        let stage = match e.method {
            stateless_common::RpcMethod::MegaGetBlockWitness => TimeoutStage::Witness,
            _ => TimeoutStage::Block,
        };
        DataProviderError::Timeout { stage, elapsed: e.elapsed }
    }
}

impl From<WitnessFetchError> for DataProviderError {
    fn from(e: WitnessFetchError) -> Self {
        match e {
            // Only a blown deadline is a timeout. A range failure is a wiring bug in this
            // process — routing it to `Timeout { Witness }` would fire the `deadline_witness`
            // alarm, which must mean "an upstream witness fetch ran out of budget".
            WitnessFetchError::Deadline(d) => d.into(),
            WitnessFetchError::NoProviderInRange { .. } => eyre::eyre!("{e}").into(),
        }
    }
}

impl From<CodeFetchError> for DataProviderError {
    fn from(e: CodeFetchError) -> Self {
        match e {
            CodeFetchError::Deadline(d) => d.into(),
            CodeFetchError::VerificationFailure { .. } => eyre::eyre!("{e}").into(),
        }
    }
}

impl From<StoreError> for DataProviderError {
    fn from(e: StoreError) -> Self {
        // Any `StoreError` surfacing at this layer is an internal persistence issue, not a
        // user-facing "not found" — the `MissingData` fall-through happens upstream of here.
        eyre::eyre!(e).into()
    }
}

/// Result alias for [`DataProvider`] fetch methods.
pub type DataProviderResult<T> = std::result::Result<T, DataProviderError>;

/// Outcome of the shared block-data fetch. `Arc` on both sides makes the result `Clone`
/// so `Shared` can hand a copy to every coalesced waiter.
type BlockDataOutcome = std::result::Result<Arc<BlockData>, Arc<DataProviderError>>;

/// The fetch future as a `'static + Send` trait object — required to store it in
/// [`futures::future::Shared`], which can't work with borrowed futures.
type BlockDataFetchFuture = Pin<Box<dyn Future<Output = BlockDataOutcome> + Send>>;

/// Shared in-flight future for the single-flight pattern.
///
/// Stored in the `in_flight` map so concurrent callers for the same block hash share one
/// fetch. [`Shared`] hands each waker a clone of the outcome — we use `Arc<BlockData>` for
/// success (refcount bump, not deep clone) and `Arc<DataProviderError>` for failure (errors
/// aren't `Clone`). Only the primary task drives the inner future; waiters are parked on its
/// waker. If the primary is cancelled, any remaining waiter keeps polling it to completion.
type BlockDataFuture = Shared<BlockDataFetchFuture>;

/// Outcome of a shared `block_hash → block_number` lookup.
type HeaderNumberOutcome = std::result::Result<u64, Arc<DataProviderError>>;

/// `'static + Send` header-number fetch future stored in [`HeaderNumberFuture`].
type HeaderNumberFetchFuture = Pin<Box<dyn Future<Output = HeaderNumberOutcome> + Send>>;

/// Shared in-flight future coalescing concurrent `eth_getHeaderByHash` misses for the same hash.
type HeaderNumberFuture = Shared<HeaderNumberFetchFuture>;

/// RAII cleanup for single-flight maps keyed by block hash. The primary inserts into the map
/// and holds this guard for the duration of its fetch; `Drop` removes the entry unconditionally
/// on **any** exit — normal return, `?`, panic unwind, or task cancellation while `shared.await`
/// is parked. Without this, a cancelled primary would leave the `Shared<_>` pinned in the map
/// until the process exits, and later callers for the same hash would subscribe to a stalled
/// future.
struct InFlightGuard<'a, V> {
    map: &'a DashMap<B256, V>,
    key: B256,
}

impl<V> Drop for InFlightGuard<'_, V> {
    fn drop(&mut self) {
        self.map.remove(&self.key);
    }
}

/// Data provider with single-flight request coalescing.
///
/// # Data Lookup Strategy
/// 1. Check the in-memory block-data cache (if enabled)
/// 2. Check local database (if configured)
/// 3. Fetch from remote RPC endpoints (multi-provider fallback handled by `RpcClient`)
///
/// # Single-Flight Pattern
/// When multiple requests arrive for the same block simultaneously, only one
/// RPC call is made. Other requests subscribe to the result via broadcast channel.
pub(crate) struct DataProvider {
    /// RPC client for upstream data fetching (handles multi-endpoint fallback internally).
    rpc_client: Arc<RpcClient>,
    /// Optional local database for pre-fetched blocks (trait object).
    db: Option<Arc<dyn BlockStore>>,
    /// Optional bounded in-memory cache of resolved block data, keyed by block hash.
    /// Fronts both the DB tier (repeated redb reads + witness decodes) and the RPC tier;
    /// its main beneficiaries are transaction-level requests, which are never
    /// response-cached and cluster on shared blocks.
    block_data_cache: Option<Arc<BlockDataCache>>,
    /// Tip height memoized by the last DB-backed [`Self::record_block_distance`], so the
    /// memory-tier hit path records its block distance without opening a redb read.
    /// `u64::MAX` = no tip observed yet.
    last_seen_db_tip: AtomicU64,
    /// In-memory contract bytecode cache backed by either `ServerDB` (local-cache mode)
    /// or [`NoopContractStore`] (stateless mode).
    /// Every contract read and every RPC-fetched contract goes through here, so
    /// repeated trace requests for the same contract hit memory instead of
    /// redb (slow) or RPC (slowest).
    contract_cache: Arc<ContractCache>,
    /// Witness-stage routing (full chain vs historical skip-generator chain) and budgets.
    /// The full-call deadline still dominates; the per-stage budgets cap how much of it the
    /// witness fetch can burn.
    witness_cfg: WitnessFetchConfig,
    /// Optional direct-from-R2 witness source. When present, every witness fetch tries it
    /// before the RPC chain; any R2 failure falls back on the remaining deadline.
    r2_witness: Option<Arc<R2WitnessSource>>,
    /// Wall-clock budget for one user-facing block-data call, from entry through
    /// header + witness + block + contract resolution. The retry loop in `RpcClient`
    /// checks this before each round and clamps its sleep accordingly, so a missing
    /// block surfaces as a typed [`DataProviderError::Timeout`] rather than hanging.
    block_fetch_timeout: Duration,
    /// Single-flight coalescing map keyed by block hash.
    ///
    /// Concurrent RPC fetches for the same block share one [`Shared`] future, so the
    /// hot path is a refcount bump. The map holds the shared future's handle for the
    /// duration of the fetch; the primary task removes it after `.await` completes.
    in_flight: DashMap<B256, BlockDataFuture>,
    /// Bounded in-memory cache of cryptographically immutable `block_hash → block_number`
    /// bindings populated exclusively from hash-verified (`verify_hash = true`) headers.
    /// Lets `ResponseCache`-hit `requireCanonical: true` requests resolve heights in O(1) RAM
    /// even when `BlockDataCache` has evicted the block or is disabled.
    block_hash_to_number: Arc<Cache<B256, u64>>,
    /// Single-flight coalescing map for upstream `eth_getHeaderByHash` misses in
    /// [`Self::verify_canonical_hash`].
    hash_number_in_flight: DashMap<B256, HeaderNumberFuture>,
    /// Bounded in-memory memo of depth-final number → canonical-hash bindings, filled by
    /// upstream resolutions for heights the sync window no longer (or never) covers and
    /// by `finalized`-tag bindings.
    /// Restart-cold by design: the first request per height after a restart pays one
    /// upstream header fetch, and a stale entry cannot outlive the process. Shared with
    /// the chain-sync hooks (see [`CanonicalHashMemo`]).
    canonical_hash_memo: CanonicalHashMemo,
    /// Monotonic maximum chain height observed from upstream answers (latest-tag
    /// resolutions, verified headers, tip seeds) and the local window tip. Only real
    /// on-chain numbers feed it, so it never exceeds the highest height ever seen as
    /// canonical — but a reorg lowers the real tip while the hint stays put, so it can
    /// overshoot the *current* tip by up to the reorg's depth. The memo gate's effective
    /// margin is therefore [`CANONICAL_MEMO_MIN_DEPTH`] minus the deepest reorg since
    /// startup; that is the precise form of the depth-finality claim.
    tip_hint: AtomicU64,
    /// Earliest instant the next upstream tip seed may fire. The lock's winner advances
    /// it by [`TIP_SEED_MIN_INTERVAL`], so exactly one request per interval pays the
    /// `eth_blockNumber` round-trip; it is only ever touched after the depth gate has
    /// already failed, never on hit paths.
    tip_seed_next: Mutex<Instant>,
}

/// Shared handle to the bounded number → canonical-hash memo. The chain-sync hooks hold a
/// clone so pipeline events can invalidate memoized bindings alongside the response
/// cache; the memo owns the reaction policy (see [`CANONICAL_MEMO_MIN_DEPTH`]), the
/// hooks only forward the events.
#[derive(Clone)]
pub(crate) struct CanonicalHashMemo(Arc<Cache<u64, B256>>);

impl CanonicalHashMemo {
    pub(crate) fn new(capacity: usize) -> Self {
        Self(Arc::new(Cache::new(capacity)))
    }

    pub(crate) fn get(&self, block_num: &u64) -> Option<B256> {
        self.0.get(block_num)
    }

    /// Caller asserts the binding can no longer reorg. Today's admitters: the depth gate
    /// in `resolve_canonical_hash`, and `finalized`-tag resolutions (final by definition).
    pub(crate) fn insert(&self, block_num: u64, hash: B256) {
        self.0.insert(block_num, hash);
    }

    /// Drops every memoized binding; they refill lazily at one header fetch per height.
    pub(crate) fn clear(&self) {
        self.0.clear();
    }

    /// Reorg reaction: a reorg at least [`CANONICAL_MEMO_MIN_DEPTH`] deep breaches the
    /// margin every memoized binding relied on — some heights may now bind to orphaned
    /// hashes, and once the sync window slides past them nothing else would ever correct
    /// the binding — so the whole memo goes. Shallower reorgs keep the memo intact:
    /// depth-gated entries are out of reach by construction, `finalized` entries by
    /// upstream's finality promise.
    pub(crate) fn on_reorg(&self, depth: u64) {
        if depth >= CANONICAL_MEMO_MIN_DEPTH {
            warn!(depth, "Deep reorg; clearing the canonical-hash memo");
            self.0.clear();
        }
    }
}

impl DataProvider {
    /// Creates a new data provider.
    ///
    /// # Arguments
    /// * `rpc_client` - RPC client for upstream data fetching
    /// * `db` - Optional local database for cached block data
    /// * `block_data_cache` - Optional in-memory cache of resolved block data
    /// * `contract_cache` - Shared in-memory contract cache (backed by the DB when present, or an
    ///   in-memory-only noop store in stateless mode)
    /// * `witness_cfg` - Witness-source routing window (by block age) and per-stage budgets
    /// * `block_fetch_timeout` - User-facing cap on the full block-fetch pipeline (header + witness
    ///   + block + contracts)
    /// * `canonical_hash_memo_capacity` - Entry cap for the in-memory canonical-hash memo
    ///
    /// The optional direct-from-R2 witness source attaches via [`Self::with_r2_witness`].
    pub fn new(
        rpc_client: Arc<RpcClient>,
        db: Option<Arc<dyn BlockStore>>,
        block_data_cache: Option<Arc<BlockDataCache>>,
        contract_cache: Arc<ContractCache>,
        witness_cfg: WitnessFetchConfig,
        block_fetch_timeout: Duration,
        canonical_hash_memo_capacity: usize,
    ) -> Self {
        Self {
            rpc_client,
            db,
            block_data_cache,
            last_seen_db_tip: AtomicU64::new(u64::MAX),
            contract_cache,
            witness_cfg,
            r2_witness: None,
            block_fetch_timeout,
            in_flight: DashMap::new(),
            block_hash_to_number: Arc::new(Cache::new(
                canonical_hash_memo_capacity.min(MAX_BLOCK_HASH_TO_NUMBER_CAPACITY),
            )),
            hash_number_in_flight: DashMap::new(),
            canonical_hash_memo: CanonicalHashMemo::new(canonical_hash_memo_capacity),
            tip_hint: AtomicU64::new(0),
            tip_seed_next: Mutex::new(Instant::now()),
        }
    }

    /// Attaches a direct-from-R2 source, tried before the RPC chain for historical
    /// witnesses. `None` keeps the RPC chain as the only witness source.
    pub fn with_r2_witness(mut self, r2_witness: Option<Arc<R2WitnessSource>>) -> Self {
        self.r2_witness = r2_witness;
        self
    }

    /// Returns block-data cache statistics, or `None` when the cache is disabled.
    pub fn block_data_cache_stats(&self) -> Option<CacheStats> {
        self.block_data_cache.as_ref().map(|cache| cache.stats())
    }

    /// Drops a block from the memory cache after its data failed execution: a decodable but
    /// incomplete witness would otherwise stay pinned, failing every retry until eviction —
    /// dropping it lets the next request refetch from the endpoints. Returns whether an
    /// entry was actually removed, so the caller can count real evictions.
    pub fn evict_block_data(&self, block_hash: &B256) -> bool {
        self.block_data_cache.as_ref().is_some_and(|cache| cache.remove(block_hash))
    }

    /// Clonable handle to the canonical-hash memo, for the chain-sync invalidation hooks.
    pub(crate) fn canonical_hash_memo(&self) -> CanonicalHashMemo {
        self.canonical_hash_memo.clone()
    }

    /// Folds an observed on-chain height into the monotonic tip hint.
    fn observe_tip(&self, block_number: u64) {
        self.tip_hint.fetch_max(block_number, Ordering::Relaxed);
    }

    /// Learns the current tip from upstream (`eth_blockNumber`) so the memo's depth gate
    /// can decide, when neither the hint nor a local window tip could. Throttled to one
    /// upstream call per [`TIP_SEED_MIN_INTERVAL`] and best-effort: throttled or failed
    /// seeds just skip memoization for this round, costing one repeat header fetch later.
    async fn seed_tip_from_upstream(&self, deadline: Instant) {
        let now = Instant::now();
        {
            let mut next = self.tip_seed_next.lock().unwrap();
            if now < *next {
                return;
            }
            *next = now + TIP_SEED_MIN_INTERVAL;
        }
        let deadline = deadline.min(now + TIP_SEED_TIMEOUT);
        // Best-effort: a deadline give-up here logs at debug in the retry loop instead of
        // the operator-paging WARN — this probe's failure is degraded right below.
        match self.rpc_client.get_latest_block_number_best_effort(Some(deadline)).await {
            Ok(tip) => {
                record_canonical_hash_resolution("tip_seed", "ok");
                self.observe_tip(tip);
            }
            Err(e) => {
                record_canonical_hash_resolution("tip_seed", "error");
                debug!(error = %e, "Upstream tip seed failed; skipping memoization this round");
            }
        }
    }

    /// Mints the single wall-clock deadline for one user-facing request, from
    /// `block_fetch_timeout`. Handlers call this once at entry and thread the result through
    /// every stage (tag resolution, canonical-hash resolution, header, witness, block,
    /// contracts) so the whole request shares ONE budget.
    pub(crate) fn fetch_deadline(&self) -> Instant {
        Instant::now() + self.block_fetch_timeout
    }

    /// The instant past which waiting for an inbound execution permit stops being useful.
    ///
    /// A request that queues past this has spent the budget its witness stage still needs, so
    /// letting it start would only trade a rejection for a deadline error — which is the
    /// outcome the admission gate exists to prevent. Derived from the two configured budgets
    /// rather than being its own knob, so it tracks whatever they are set to.
    ///
    /// The reserve normally *is* the witness budget, but falls back to half the request's
    /// budget when the witness timeout does not fit inside it. `--witness-timeout` may legally
    /// be set at or above `--block-fetch-timeout` — the witness sub-deadline is a `min` against
    /// the outer one, so a larger value simply never binds — and reserving all of it would
    /// leave a permit wait of zero, silently turning `--admission-max-queue` into a no-op: the
    /// server would shed hard at exactly `max_concurrent` while the permit-wait histogram read
    /// zero, pointing an operator at client load rather than at their own timeout setting.
    /// Half is the share the witness stage already reserves for its own fallbacks.
    pub(crate) fn permit_cutoff(&self, deadline: Instant) -> Instant {
        deadline.checked_sub(self.permit_reserve()).unwrap_or_else(Instant::now)
    }

    /// The share of a request's budget held back from the admission queue for the work itself.
    fn permit_reserve(&self) -> Duration {
        permit_reserve(self.witness_cfg.witness_timeout, self.block_fetch_timeout)
    }

    /// The longest a request may wait for an execution permit under the configured budgets —
    /// published at startup so an operator can see what `--admission-max-queue` actually buys.
    pub(crate) fn max_permit_wait(&self) -> Duration {
        self.block_fetch_timeout.saturating_sub(self.permit_reserve())
    }

    /// Resolves a block number to its canonical block hash.
    ///
    /// This is what makes number-keyed requests safe to serve from the hash-keyed response
    /// cache: the number → hash binding is resolved *before* the cache lookup, so a reorged
    /// height resolves to the new hash and misses cleanly instead of serving a dead block.
    ///
    /// Lookup order: the bounded canonical window, then the in-memory memo of depth-final
    /// bindings, then upstream `eth_getHeaderByNumber` on the shared `deadline`. A DB
    /// read error is logged and falls through to the next tier rather than failing the
    /// request.
    ///
    /// **Memoization**: an upstream-resolved header (fetched with `verify_hash = true`,
    /// so its hash provably matches its content) is memoized — only when more than
    /// [`CANONICAL_MEMO_MIN_DEPTH`] below the observed tip, where the binding can no
    /// longer reorg — so repeat requests for historical heights resolve locally for the
    /// lifetime of the process. Shallow and above-window heights resolve upstream every
    /// time. When neither the hint nor a window tip can decide (stateless mode with
    /// numeric-only traffic), a throttled `eth_blockNumber` seed learns the tip.
    pub(crate) async fn resolve_canonical_hash(
        &self,
        block_num: u64,
        deadline: Instant,
    ) -> DataProviderResult<B256> {
        let hash = self
            .resolve_canonical_hash_inner(block_num, deadline, CanonicalHashLookup::ByNumber)
            .await?;
        Ok(hash.expect("ByNumber lookup uses get_header_with_deadline and never returns None"))
    }

    /// Shared implementation of [`Self::resolve_canonical_hash`] and
    /// [`Self::verify_canonical_hash`].
    ///
    /// - [`CanonicalHashLookup::ByNumber`]: consults the local `CANONICAL_CHAIN` window at any
    ///   height and retries upstream `null` responses up to `deadline` via
    ///   `get_header_with_deadline`.
    /// - [`CanonicalHashLookup::VerifyExplicitHash`] (EIP-1898 `requireCanonical: true`): trusts
    ///   local DB rows only strictly deeper than [`CANONICAL_MEMO_MIN_DEPTH`] below `db_tip` itself
    ///   — never anchored on `tip_hint`, because an upstream tip advancing past a stalled sync
    ///   window does not make stale local DB rows final — and probes upstream via
    ///   `find_header_with_deadline` so an above-head orphan hash fast-fails as `Ok(None)`
    ///   (`NonCanonicalBlock`) instead of spinning to `deadline` (`Timeout`), while still probing
    ///   every configured data provider on `null` for fresh-tip replication lag.
    async fn resolve_canonical_hash_inner(
        &self,
        block_num: u64,
        deadline: Instant,
        mode: CanonicalHashLookup,
    ) -> DataProviderResult<Option<B256>> {
        if let Some(db) = &self.db &&
            (matches!(mode, CanonicalHashLookup::ByNumber) ||
                db_tip_height(Some(db.as_ref())).is_some_and(|tip| {
                    block_num < tip.saturating_sub(CANONICAL_MEMO_MIN_DEPTH)
                }))
        {
            match db.get_block_hash(block_num) {
                Ok(Some(hash)) => {
                    record_canonical_hash_resolution("db", "ok");
                    return Ok(Some(hash));
                }
                Ok(None) => record_canonical_hash_resolution("db", "miss"),
                Err(e) => {
                    record_canonical_hash_resolution("db", "error");
                    warn!(
                        block_number = block_num,
                        error = %e,
                        "Local canonical-hash read failed; trying the next tier",
                    );
                }
            }
        }
        if let Some(hash) = self.canonical_hash_memo.get(&block_num) {
            record_canonical_hash_resolution("memo", "ok");
            return Ok(Some(hash));
        }
        record_canonical_hash_resolution("memo", "miss");

        let block_id = BlockId::Number(BlockNumberOrTag::Number(block_num));
        let header = match mode {
            CanonicalHashLookup::ByNumber => {
                match self.rpc_client.get_header_with_deadline(block_id, true, Some(deadline)).await
                {
                    Ok(header) => {
                        record_canonical_hash_resolution("upstream", "ok");
                        header
                    }
                    Err(e) => {
                        record_canonical_hash_resolution("upstream", "error");
                        return Err(e.into());
                    }
                }
            }
            CanonicalHashLookup::VerifyExplicitHash => {
                match self
                    .rpc_client
                    .find_header_with_deadline(block_id, true, Some(deadline))
                    .await
                {
                    Ok(Some(header)) => {
                        record_canonical_hash_resolution("upstream", "ok");
                        header
                    }
                    Ok(None) => {
                        record_canonical_hash_resolution("upstream", "miss");
                        return Ok(None);
                    }
                    Err(e) => {
                        record_canonical_hash_resolution("upstream", "error");
                        return Err(e.into());
                    }
                }
            }
        };

        // Memoize only depth-final heights. The tip hint never exceeds the highest height
        // ever seen as canonical (see `tip_hint` for the reorg-slack caveat), so a gate
        // that passes on it is final within the `CANONICAL_MEMO_MIN_DEPTH` assumption.
        // When the hint alone cannot admit the height (typically just the first
        // resolution after startup — a header can never qualify its own height), consult
        // the sync window's tip; without one (stateless mode, or an empty window) fall
        // back to a throttled upstream tip seed. A present-but-lagging window tip gets no
        // seed: the window is that mode's authority, its lag is bounded by the
        // stale-reset threshold, and skipped memoization is only ever a missed
        // optimization.
        self.observe_tip(header.number);
        let gate = |hint: u64| block_num < hint.saturating_sub(CANONICAL_MEMO_MIN_DEPTH);
        if !gate(self.tip_hint.load(Ordering::Relaxed)) {
            match db_tip_height(self.db.as_deref()) {
                Some(tip) => self.observe_tip(tip),
                None => self.seed_tip_from_upstream(deadline).await,
            }
        }
        if gate(self.tip_hint.load(Ordering::Relaxed)) {
            self.canonical_hash_memo.insert(block_num, header.hash);
        }
        Ok(Some(header.hash))
    }

    /// Resolves `block_hash` to its block number via RAM `BlockDataCache`, the bounded
    /// immutable `block_hash_to_number` cache, or a single-flight upstream
    /// `eth_getHeaderByHash` (`verify_hash = true`) lookup.
    ///
    /// Only hash-verified headers populate `block_hash_to_number`: because `block_hash`
    /// commits to `header.number`, the mapping is cryptographically immutable across reorgs
    /// (orphans still belong to their height; canonicality is checked separately). Unknown
    /// hashes (`Ok(None)`) and transient errors are never cached so random hashes cannot
    /// evict valid entries.
    async fn resolve_block_number_by_hash(
        &self,
        block_hash: B256,
        deadline: Instant,
    ) -> DataProviderResult<u64> {
        if let Some(num) =
            self.block_data_cache.as_ref().and_then(|c| c.peek_block_number(&block_hash))
        {
            return Ok(num);
        }
        if let Some(num) = self.block_hash_to_number.get(&block_hash) {
            return Ok(num);
        }

        let (shared, _guard) = match self.hash_number_in_flight.entry(block_hash) {
            dashmap::Entry::Occupied(occupied) => {
                let fut = occupied.get().clone();
                drop(occupied);
                let start = Instant::now();
                return match tokio::time::timeout_at(deadline.into(), fut).await {
                    Ok(res) => shared_to_result(res),
                    Err(_) => Err(DataProviderError::Timeout {
                        stage: TimeoutStage::Block,
                        elapsed: start.elapsed(),
                    }),
                };
            }
            dashmap::Entry::Vacant(vacant) => {
                // Re-check under the shard lock in case a primary completed and removed its
                // in-flight entry between the fast-path lookup and acquiring this entry.
                if let Some(num) = self.block_hash_to_number.get(&block_hash) {
                    return Ok(num);
                }
                let rpc_client = Arc::clone(&self.rpc_client);
                let cache = Arc::clone(&self.block_hash_to_number);
                let fut: HeaderNumberFetchFuture = Box::pin(async move {
                    let header = rpc_client
                        .find_header_with_deadline(
                            BlockId::Hash(block_hash.into()),
                            true,
                            Some(deadline),
                        )
                        .await
                        .map_err(|e| Arc::new(DataProviderError::from(e)))?
                        .ok_or_else(|| Arc::new(DataProviderError::BlockNotFound(block_hash)))?;
                    // Insert inside the shared future so exactly one insert runs per fetch,
                    // even if the primary is cancelled while a coalesced waiter finishes it.
                    cache.insert(block_hash, header.number);
                    Ok(header.number)
                });
                let shared = fut.shared();
                vacant.insert(shared.clone());
                let guard = InFlightGuard { map: &self.hash_number_in_flight, key: block_hash };
                (shared, guard)
            }
        };

        shared_to_result(shared.await)
    }

    /// Verifies that `block_hash` is currently canonical (EIP-1898 `requireCanonical: true`) and
    /// returns its block number so callers can reuse it as `known_number` on a cache miss.
    pub async fn verify_canonical_hash(
        &self,
        block_hash: B256,
        deadline: Instant,
    ) -> DataProviderResult<u64> {
        let block_num = self.resolve_block_number_by_hash(block_hash, deadline).await?;
        let canonical = self
            .resolve_canonical_hash_inner(
                block_num,
                deadline,
                CanonicalHashLookup::VerifyExplicitHash,
            )
            .await?;
        if canonical != Some(block_hash) {
            return Err(DataProviderError::NonCanonicalBlock {
                block_hash,
                block_number: block_num,
            });
        }
        Ok(block_num)
    }

    /// Tiered block-data lookup: memory cache → local DB → single-flight RPC fetch, all
    /// keyed by `block_hash`, bounded by the caller's `deadline` (the tail of the shared
    /// per-request budget minted by [`Self::fetch_deadline`]).
    ///
    /// `known_number` (from a by-number resolution, tag binding, or transaction lookup)
    /// spares a cold miss the fetch pipeline's number-discovery header round trip. It
    /// only routes the witness fetch — data is keyed and fetched purely by `block_hash` —
    /// so it need only be hash-consistent, not trusted: the served block's own header is
    /// cross-checked against it here at the single exit, so a drifted pair fails typed
    /// on every tier alike, coalesced waiters included.
    pub(crate) async fn get_block_data(
        &self,
        block_hash: B256,
        known_number: Option<u64>,
        deadline: Instant,
    ) -> DataProviderResult<Arc<BlockData>> {
        let data = self.get_block_data_tiered(block_hash, known_number, deadline).await?;
        check_known_number(&data.block, block_hash, known_number)?;
        Ok(data)
    }

    /// Tier walk for [`Self::get_block_data`], which owns the `known_number` contract
    /// check; here the number only routes the fetch.
    async fn get_block_data_tiered(
        &self,
        block_hash: B256,
        known_number: Option<u64>,
        deadline: Instant,
    ) -> DataProviderResult<Arc<BlockData>> {
        let start = Instant::now();

        // Memory tier: a hit skips the DB read + witness decode entirely.
        if let Some(cache) = &self.block_data_cache &&
            let Some(data) = cache.get(&block_hash)
        {
            trace!(
                block_hash = %block_hash,
                source = "memory",
                "Block data retrieved from memory cache"
            );
            DataSourceMetrics::new_for_source("memory").record();
            SingleFlightMetrics::new_for_type("bypassed").record();
            self.record_block_distance_cached(data.block.header.number);
            return Ok(data);
        }

        // Try the local DB next. `Ok(None)` = "not in DB, fall through"; `Err(..)` surfaces
        // typed errors (e.g. a `Timeout` from contract resolution) so we don't then burn the
        // remaining deadline on an RPC call that is guaranteed to hit the same timeout.
        if let Some(db) = &self.db &&
            let Some(data) = self
                .get_block_data_from_db(db.as_ref(), block_hash, known_number, deadline)
                .await?
        {
            trace!(
                block_hash = %block_hash,
                source = "database",
                elapsed_ms = start.elapsed().as_millis() as u64,
                "Block data retrieved from local DB"
            );
            DataSourceMetrics::new_for_source("db").record();
            SingleFlightMetrics::new_for_type("bypassed").record();
            self.record_block_distance(data.block.header.number);
            let data = Arc::new(data);
            if let Some(cache) = &self.block_data_cache {
                cache.insert(block_hash, Arc::clone(&data));
            }
            return Ok(data);
        }

        // Fall back to RPC
        trace!(
            block_hash = %block_hash,
            source = "rpc",
            "Fetching block data from RPC"
        );
        let data = self.fetch_block_data_single_flight(block_hash, known_number, deadline).await?;

        trace!(
            block_hash = %block_hash,
            source = "rpc",
            elapsed_ms = start.elapsed().as_millis() as u64,
            "Block data fetched from RPC"
        );

        self.record_block_distance(data.block.header.number);
        Ok(data)
    }

    /// Resolves a transaction hash to its mined block coordinates under `deadline`.
    ///
    /// # Non-canonical / reorg lag tradeoff
    ///
    /// Performs non-canonical by-hash transaction probing via
    /// [`RpcClient::get_transaction_by_hash_with_deadline`] without a follow-up canonicality
    /// check on `block_hash` (matching Geth/Reth's by-hash transaction tracing). During a brief
    /// reorg lag window where synced providers answer `null`/pending while a lagging replica still
    /// serves an orphaned mined copy, the probe favors the mined copy; this is an accepted
    /// tradeoff that prioritizes fresh-tip replication-lag availability over a symmetric
    /// round-robin data pool where canonical leadership cannot be distinguished per endpoint.
    #[instrument(skip(self), name = "resolve_tx_location", fields(tx_hash = %tx_hash))]
    pub async fn resolve_tx_location(
        &self,
        tx_hash: B256,
        deadline: Instant,
    ) -> DataProviderResult<TxLocation> {
        trace!(tx_hash = %tx_hash, "Looking up transaction");

        // Fetch the transaction to find its block. The outer result is `Err(Deadline)`; the
        // inner is `Err` for "tx exists but has no block_hash" (pending) — classify explicitly
        // so `trace_parity_transaction` returns `null` instead of `-32000 internal error`.
        let (tx, block_hash) = self
            .rpc_client
            .get_transaction_by_hash_with_deadline(tx_hash, Some(deadline))
            .await?
            .map_err(|_| DataProviderError::TransactionPending(tx_hash))?
            .ok_or(DataProviderError::TransactionNotFound(tx_hash))?;

        let tx_index =
            tx.transaction_index.ok_or(DataProviderError::TransactionPending(tx_hash))? as usize;

        debug!(
            tx_hash = %tx_hash,
            block_hash = %block_hash,
            tx_index,
            "Transaction located in block"
        );

        Ok(TxLocation { block_hash, block_number: tx.block_number, tx_index })
    }

    /// Resolves a block tag to a concrete block number — and, for the upstream tags, the
    /// canonical hash bound to it — on the caller's `deadline`.
    ///
    /// Numeric tags are a pure local no-op and return no hash: their number → hash binding
    /// comes from [`Self::resolve_canonical_hash`]. `Latest`/`Pending`/`Finalized`/`Safe` must
    /// hit upstream to learn the tip (`Pending` resolves along the same upstream `Latest` path,
    /// matching Reth's `pending_block_as_latest` behavior for block-level tracing), and that one
    /// hash-verified header fetch already carries the hash, so it is returned instead of
    /// re-resolved by number. The shared `deadline` (from [`Self::fetch_deadline`]) bounds the
    /// fetch, so a stuck upstream surfaces as a typed [`DataProviderError::Timeout`]. Tag
    /// resolutions count into the canonical-hash-resolution metric under source `"tag"`, and a
    /// `finalized` binding also feeds the memo (see the inline comment).
    pub async fn resolve_block_number(
        &self,
        tag: BlockNumberOrTag,
        deadline: Instant,
    ) -> DataProviderResult<(u64, Option<B256>)> {
        match tag {
            BlockNumberOrTag::Number(n) => Ok((n, None)),
            BlockNumberOrTag::Earliest => Ok((0, None)),
            BlockNumberOrTag::Latest |
            BlockNumberOrTag::Pending |
            BlockNumberOrTag::Finalized |
            BlockNumberOrTag::Safe => {
                // Resolve `pending` against upstream `latest` so tracing always targets a
                // mined canonical block with an available witness.
                let upstream_tag = match tag {
                    BlockNumberOrTag::Pending => BlockNumberOrTag::Latest,
                    other => other,
                };
                let header = self
                    .rpc_client
                    .get_header_with_deadline(BlockId::Number(upstream_tag), true, Some(deadline))
                    .await
                    .inspect_err(|_| record_canonical_hash_resolution("tag", "error"))?;
                record_canonical_hash_resolution("tag", "ok");
                self.observe_tip(header.number);
                // `finalized` is final by definition — a stronger guarantee than the
                // depth gate, and one its own tip observation would defeat by raising
                // the hint to this very height. `safe` is deliberately not memoized:
                // how far it can still reorg is upstream policy this server cannot
                // assert.
                if matches!(tag, BlockNumberOrTag::Finalized) {
                    self.canonical_hash_memo.insert(header.number, header.hash);
                }
                Ok((header.number, Some(header.hash)))
            }
        }
    }

    /// Records the distance of a requested block from the local chain tip, memoizing the
    /// tip for [`Self::record_block_distance_cached`].
    fn record_block_distance(&self, block_number: u64) {
        if let Some(tip) = db_tip_height(self.db.as_deref()) {
            self.last_seen_db_tip.store(tip, Ordering::Relaxed);
            let distance = tip.saturating_sub(block_number);
            ChainSyncMetrics::create().record_block_distance(distance);
        }
    }

    /// [`Self::record_block_distance`] against the memoized tip, for the memory-tier hit
    /// path: a pure cache hit must not open a redb read just for this histogram. The memo
    /// can lag the real tip by the blocks synced since the last DB-backed serve, which is
    /// immaterial for a distance distribution; with no tip observed yet (stateless mode, or
    /// no DB-backed serve so far) nothing is recorded, matching the DB-backed variant.
    fn record_block_distance_cached(&self, block_number: u64) {
        let tip = self.last_seen_db_tip.load(Ordering::Relaxed);
        if tip != u64::MAX {
            ChainSyncMetrics::create().record_block_distance(tip.saturating_sub(block_number));
        }
    }

    /// Gets block data from the local database using LightWitness.
    ///
    /// Takes the shared `deadline` so contract resolution (which can hit RPC on cache miss)
    /// respects the same budget as the rest of the call.
    ///
    /// Returns:
    /// - `Ok(Some(data))` — block found and fully resolved.
    /// - `Ok(None)` — block not in DB (expected cache miss) OR backend read error (logged and
    ///   treated as a miss so the caller falls through to RPC).
    /// - `Err(..)` — typed `DataProviderError` from the drift check or contract resolution (e.g.
    ///   `Timeout`). These must surface immediately; falling through to RPC would just time out
    ///   again on the shared deadline with confusing double-wait behavior.
    async fn get_block_data_from_db(
        &self,
        db: &dyn BlockStore,
        block_hash: alloy_primitives::BlockHash,
        known_number: Option<u64>,
        deadline: Instant,
    ) -> DataProviderResult<Option<BlockData>> {
        let overall_start = Instant::now();

        // Get block data from database using light witness (fast deserialization).
        let start = Instant::now();
        let (block, witness) = match db.get_block_and_witness(block_hash) {
            Ok(v) => v,
            Err(StoreError::MissingData { .. }) => return Ok(None),
            Err(e) => {
                // Real backend error (redb I/O, decode corruption). Log it — but still fall
                // through to RPC so the request isn't lost. `Ok(None)` signals that to the
                // caller, and the warn preserves the operator signal.
                warn!(
                    block_hash = %block_hash,
                    error = %e,
                    "Local DB read failed; falling back to RPC",
                );
                return Ok(None);
            }
        };
        // Fast-path twin of the exit check: fail a drifted pair off the stored header
        // before contract resolution can burn the remaining deadline upstream.
        check_known_number(&block, block_hash, known_number)?;
        let db_read_secs = start.elapsed().as_secs_f64();
        let db_read_ms = start.elapsed().as_millis();

        ChainSyncMetrics::create().record_db_read(db_read_secs);

        // Extract code hashes and get contracts. Contract resolution can time out; that typed
        // error propagates through `?` without being wrapped in `eyre::Error`, so the caller
        // surfaces it directly instead of misinterpreting it as a DB miss.
        let start = Instant::now();
        let code_hashes = crate::tracing_executor::extract_code_hashes(&witness);
        let num_contracts = code_hashes.len();
        let contracts = self.resolve_contracts(&code_hashes, deadline).await?;
        let fetch_contracts_ms = start.elapsed().as_millis();

        let total_ms = overall_start.elapsed().as_millis();

        if db_read_ms >= SLOW_STAGE_THRESHOLD_MS || fetch_contracts_ms >= SLOW_STAGE_THRESHOLD_MS {
            warn!(
                block_number = block.header.number,
                block_hash = %block_hash,
                tx_count = block.transactions.len(),
                num_contracts,
                db_read_ms = db_read_ms as u64,
                fetch_contracts_ms = fetch_contracts_ms as u64,
                total_ms = total_ms as u64,
                "get_block_data_from_db slow stages detected"
            );
        }

        Ok(Some(BlockData::new(block, witness, contracts)))
    }

    /// Single-flight fetch via [`futures::future::Shared`]: concurrent callers for the same
    /// block hash subscribe to one in-flight future. The primary holds an [`InFlightGuard`]
    /// for the duration of its fetch, so the map entry is cleaned up on every exit path —
    /// including task cancellation at `shared.await`. Coalesced waiters don't own the entry
    /// and can drop freely; they just hold their own `Shared` clone.
    async fn fetch_block_data_single_flight(
        &self,
        block_hash: B256,
        known_number: Option<u64>,
        deadline: Instant,
    ) -> DataProviderResult<Arc<BlockData>> {
        // `_guard` is only set on the primary path; coalesced waiters leave it `None`.
        let (shared, _guard) = match self.in_flight.entry(block_hash) {
            dashmap::Entry::Occupied(occupied) => {
                let fut = occupied.get().clone();
                drop(occupied);
                SingleFlightMetrics::new_for_type("coalesced").record();
                trace!(block_hash = %block_hash, "Joining existing in-flight request");
                return shared_to_result(fut.await);
            }
            dashmap::Entry::Vacant(vacant) => {
                // Build the owned future. `Arc::clone` the client so the future is `'static`
                // (doesn't borrow `self`) — `Shared` requires `'static` futures.
                let rpc_client = Arc::clone(&self.rpc_client);
                let db = self.db.clone();
                let contract_cache = Arc::clone(&self.contract_cache);
                let witness_cfg = self.witness_cfg;
                let r2_witness = self.r2_witness.clone();
                // The band anchors on the chain, not on how far this process has ingested:
                // a reader lagging the chain does not make an overdue object any less
                // overdue. This is half the estimate — the fetch raises it by the DB tip,
                // which it reads anyway — and `0` here lands everything in the frontier,
                // the safe side, until something is learned.
                let chain_tip = self.tip_hint.load(Ordering::Relaxed);
                let block_data_cache = self.block_data_cache.clone();
                let fut: BlockDataFetchFuture = Box::pin(async move {
                    let data = do_fetch_block_data(
                        rpc_client,
                        db,
                        contract_cache,
                        witness_cfg,
                        r2_witness,
                        chain_tip,
                        block_hash,
                        known_number,
                        deadline,
                    )
                    .await
                    .map(Arc::new)
                    .map_err(Arc::new)?;
                    // Inserting inside the shared future gives exactly one insert per fetch
                    // and still runs when the primary caller is cancelled while a coalesced
                    // waiter drives the future to completion.
                    if let Some(cache) = &block_data_cache {
                        cache.insert(block_hash, Arc::clone(&data));
                    }
                    Ok(data)
                });
                let shared = fut.shared();
                vacant.insert(shared.clone());
                // Guard must be constructed *after* the insert so cancellation before the
                // insert doesn't try to remove an entry that was never added.
                let guard = InFlightGuard { map: &self.in_flight, key: block_hash };
                (shared, Some(guard))
            }
        };
        SingleFlightMetrics::new_for_type("new").record();

        trace!(block_hash = %block_hash, "Starting new block data fetch");
        let result = shared.await;

        // `_guard` drops here, unconditionally removing the map entry. On cancellation at
        // `shared.await` it drops via unwind; on panic likewise. A late arrival in the
        // tiny window between `shared.await` returning and the guard actually dropping
        // may subscribe to a Shared whose inner future has already resolved — that's fine,
        // they get the cached result.
        shared_to_result(result)
    }

    /// Resolves contract bytecodes via the three-tier cache chain:
    /// memory (`ContractCache`) → persistent store (`ServerDB` in local-cache mode,
    /// [`NoopContractStore`] in stateless mode) → upstream RPC.
    ///
    /// The RPC tier goes through `RpcClient::get_codes_with_deadline(.., verify=true, deadline)`
    /// — parallel fetch plus hash verification sharing the caller's deadline. Entries promoted
    /// through the cache are trusted on subsequent hits (no re-verification).
    async fn resolve_contracts(
        &self,
        code_hashes: &[B256],
        deadline: Instant,
    ) -> DataProviderResult<HashMap<B256, Bytecode>> {
        resolve_contracts_inner(&self.rpc_client, &self.contract_cache, code_hashes, deadline).await
    }
}

/// Unwraps a `Result<T, Arc<DataProviderError>>` (the output type of a shared single-flight
/// future) into the owned `DataProviderResult<T>` callers expect.
///
/// `DataProviderError` isn't `Clone`, so `Shared` hands every caller an `Arc<_>`. `Arc::try_unwrap`
/// isn't a viable extraction path here: `Shared`'s internal `Inner` holds its own clone of the
/// result for as long as the local `shared` binding lives at the call site, so the refcount is
/// always ≥ 2 when this function runs. Instead, we reconstruct the typed variant from a shared
/// reference — the `Timeout`/`NotFound`/`Pending` variants carry only `Copy` fields, and
/// `Internal` holds an `Arc<eyre::Error>` so we share the same pointer (and the full cause
/// chain) across coalesced waiters. The RPC layer keeps seeing `-32001` for `Timeout` etc.
/// regardless of how many callers coalesced on the same fetch, and operators still see the
/// full "caused by" trail for redb / bincode / transport decode errors.
fn shared_to_result<T>(r: std::result::Result<T, Arc<DataProviderError>>) -> DataProviderResult<T> {
    r.map_err(|arc| match arc.as_ref() {
        DataProviderError::Timeout { stage, elapsed } => {
            DataProviderError::Timeout { stage: *stage, elapsed: *elapsed }
        }
        DataProviderError::BlockNotFound(h) => DataProviderError::BlockNotFound(*h),
        DataProviderError::TransactionNotFound(h) => DataProviderError::TransactionNotFound(*h),
        DataProviderError::TransactionPending(h) => DataProviderError::TransactionPending(*h),
        DataProviderError::NonCanonicalBlock { block_hash, block_number } => {
            DataProviderError::NonCanonicalBlock {
                block_hash: *block_hash,
                block_number: *block_number,
            }
        }
        DataProviderError::Internal(e) => DataProviderError::Internal(Arc::clone(e)),
    })
}

/// Lookup flavor for [`DataProvider::resolve_canonical_hash_inner`].
#[derive(Clone, Copy)]
enum CanonicalHashLookup {
    /// By-number request: trusts shallow local DB rows and retries upstream `null` to deadline.
    ByNumber,
    /// Explicit-hash canonicality check (`requireCanonical: true`): trusts only deep-finalized
    /// DB rows and probes upstream with `find_header_with_deadline` so above-head orphans
    /// fast-fail as `NonCanonicalBlock`.
    VerifyExplicitHash,
}

/// Free function version of the fetch pipeline so it can be `.shared()` without borrowing `self`.
///
/// Performs the complete RPC fetch sequence:
/// 1. Fetch witness and full block in parallel, each subject to the shared `deadline`. The witness
///    arm first learns the block number — `known_number`, or one header fetch when the caller
///    lacked it — while the hash-keyed full-block fetch starts immediately. The witness stage also
///    gets a sub-deadline: `min(deadline, now + witness_timeout)`, tightened further for old blocks
///    (see `witness_deadline_for`).
/// 2. The witness arrives as a `LightWitness` already (zero-validation light decode).
/// 3. Extract code hashes from witness and fetch contract bytecodes (shares `deadline`).
/// 4. Assemble the [`BlockData`] shared by every request for this block; [`BlockData::new`] wraps
///    the witness in its execution form ([`stateless_core::LightWitnessExecutor`]), building its
///    direct-lookup table once.
// One call site, and `.shared()` requires owned handles (see above) — a params struct would add
// a type to keep in sync without encapsulating anything.
#[allow(clippy::too_many_arguments)]
async fn do_fetch_block_data(
    rpc_client: Arc<RpcClient>,
    db: Option<Arc<dyn BlockStore>>,
    contract_cache: Arc<ContractCache>,
    witness_cfg: WitnessFetchConfig,
    r2_witness: Option<Arc<R2WitnessSource>>,
    chain_tip: u64,
    block_hash: B256,
    known_number: Option<u64>,
    deadline: Instant,
) -> DataProviderResult<BlockData> {
    let overall_start = Instant::now();

    // Step 1: witness and full-block fetches in parallel. Only the witness arm needs the
    // block number (source routing + the deadline heuristic), so it resolves
    // `known_number` or one discovery header fetch while the hash-keyed block fetch
    // starts immediately. `try_join!` lets the block arm's drift check cancel the
    // witness arm, which against a hash-filtering source could only miss until its
    // deadline. The tip is read once and shared by the heuristic and the routing.
    let db_tip = db_tip_height(db.as_deref());
    let witness_arm = async {
        let start = Instant::now();
        let (block_number, fetch_header_ms) = match known_number {
            Some(number) => (number, 0),
            None => {
                let header = rpc_client
                    .get_header_with_deadline(
                        BlockId::Hash(block_hash.into()),
                        false,
                        Some(deadline),
                    )
                    .await?;
                (header.number, start.elapsed().as_millis())
            }
        };
        let witness_deadline = witness_deadline_for(db_tip, block_number, &witness_cfg, deadline);
        let witness = fetch_witness(
            &rpc_client,
            &witness_cfg,
            r2_witness.as_deref(),
            db_tip,
            chain_tip,
            block_number,
            block_hash,
            witness_deadline,
        )
        .await?;
        Ok::<_, DataProviderError>((block_number, fetch_header_ms, witness, start.elapsed()))
    };
    let block_arm = async {
        let start = Instant::now();
        let block = rpc_client
            .get_block_with_deadline(BlockId::Hash(block_hash.into()), true, Some(deadline))
            .await
            .map_err(DataProviderError::from)?;
        // The fetched block is upstream's authority on this hash's height: a
        // `known_number` it disagrees with is a drifted pair — fail typed, cancelling
        // the witness arm.
        check_known_number(&block, block_hash, known_number)?;
        Ok((block, start.elapsed()))
    };
    let (
        (block_number, fetch_header_ms, (witness, _mpt_witness), witness_elapsed),
        (block, block_elapsed),
    ) = tokio::try_join!(witness_arm, block_arm)?;

    // Step 2: the light decode already produced a LightWitness — no conversion.
    let fetch_witness_ms = witness_elapsed.as_millis().saturating_sub(fetch_header_ms);
    // Guards the discovery arm, where the header-by-hash and block-by-hash answers could
    // still disagree; with `known_number` the block arm already checked.
    check_known_number(&block, block_hash, Some(block_number))?;
    let fetch_full_block_ms = block_elapsed.as_millis();

    // Step 3: Extract code hashes and fetch contracts.
    let start = Instant::now();
    let code_hashes = crate::tracing_executor::extract_code_hashes(&witness);
    let num_contracts = code_hashes.len();
    let contracts =
        resolve_contracts_inner(&rpc_client, &contract_cache, &code_hashes, deadline).await?;
    let fetch_contracts_ms = start.elapsed().as_millis();

    let total_ms = overall_start.elapsed().as_millis();

    if fetch_header_ms >= SLOW_STAGE_THRESHOLD_MS ||
        fetch_witness_ms >= SLOW_STAGE_THRESHOLD_MS ||
        fetch_full_block_ms >= SLOW_STAGE_THRESHOLD_MS ||
        fetch_contracts_ms >= SLOW_STAGE_THRESHOLD_MS
    {
        warn!(
            block_number,
            block_hash = %block_hash,
            tx_count = block.transactions.len(),
            num_contracts,
            fetch_header_ms = fetch_header_ms as u64,
            fetch_witness_ms = fetch_witness_ms as u64,
            fetch_full_block_ms = fetch_full_block_ms as u64,
            fetch_contracts_ms = fetch_contracts_ms as u64,
            total_ms = total_ms as u64,
            "do_fetch_block_data slow stages detected"
        );
    }

    Ok(BlockData::new(block, witness, contracts))
}

/// Typed failure for a (number, hash) pair that drifted: `actual` is the fetched block's
/// own height — upstream's answer for `block_hash` itself — and `supplied` the number
/// that routed the fetch.
fn drifted_number_error(block_hash: B256, actual: u64, supplied: u64) -> DataProviderError {
    eyre::eyre!("block {block_hash} is at height {actual}, not the supplied {supplied}").into()
}

/// Cross-checks `known_number` against the served block's own header, so a drifted pair
/// fails identically on every tier. A cached entry is still correct for its hash and
/// stays put; only this caller's request fails.
fn check_known_number(
    block: &Block<Transaction>,
    block_hash: B256,
    known_number: Option<u64>,
) -> DataProviderResult<()> {
    if let Some(number) = known_number &&
        block.header.number != number
    {
        return Err(drifted_number_error(block_hash, block.header.number, number));
    }
    Ok(())
}

/// Reads the local DB's canonical tip height, `None` when no DB is configured or the tip is
/// unknown.
fn db_tip_height(db: Option<&dyn BlockStore>) -> Option<u64> {
    db.and_then(|db| db.get_canonical_tip().ok().flatten().map(|tip| tip.block_number))
}

/// Whether a block is at or below the local tip. `false` with no local DB — a new block's
/// witness may still be generating upstream, so unknown conservatively counts as new.
fn is_old_block(db_tip: Option<u64>, block_number: u64) -> bool {
    db_tip.is_some_and(|tip| block_number <= tip)
}

/// Witness-stage budget for a block: full `witness_timeout` for **new** blocks (above local tip
/// or no local DB — covers "witness still being generated upstream"), and the separately
/// configurable `old_block_witness_timeout` (clamped to `witness_timeout`) for blocks at or
/// below the tip.
fn witness_budget(db_tip: Option<u64>, block_number: u64, cfg: &WitnessFetchConfig) -> Duration {
    if is_old_block(db_tip, block_number) {
        cfg.witness_timeout.min(cfg.old_block_witness_timeout)
    } else {
        cfg.witness_timeout
    }
}

/// Picks the effective deadline for a witness fetch: [`witness_budget`] from now, clamped by the
/// outer call deadline.
fn witness_deadline_for(
    db_tip: Option<u64>,
    block_number: u64,
    cfg: &WitnessFetchConfig,
    outer_deadline: Instant,
) -> Instant {
    let budget = witness_budget(db_tip, block_number, cfg);
    let stage_deadline = Instant::now() + budget;
    trace!(
        block_number,
        db_tip,
        budget_ms = budget.as_millis() as u64,
        "Computed witness stage deadline",
    );
    stage_deadline.min(outer_deadline)
}

/// Whether a block is historical for witness routing: at least `local_window` blocks below the
/// local tip (see [`DEFAULT_WITNESS_LOCAL_WINDOW`] for why the window matters). Unknown tip
/// (or an overflowing window) conservatively counts as recent.
fn is_historical(db_tip: Option<u64>, block_number: u64, local_window: u64) -> bool {
    match (db_tip, block_number.checked_add(local_window)) {
        (Some(tip), Some(horizon)) => horizon <= tip,
        _ => false,
    }
}

/// Witness route for a block: how many leading witness endpoints to skip, plus the metrics
/// source label. Historical blocks skip the internal generator at index 0 — but only with a
/// fallback endpoint to skip to (`can_skip_generator`, so the skip-aware fetch never sees an
/// empty rotation); everything else uses the full chain.
fn witness_route(
    can_skip_generator: bool,
    db_tip: Option<u64>,
    block_number: u64,
    local_window: u64,
) -> (usize, &'static str) {
    if can_skip_generator && is_historical(db_tip, block_number, local_window) {
        (1, "witness_historical")
    } else {
        (0, "witness_generator")
    }
}

/// Fetches witness data. The `deadline` is the witness stage's effective deadline (see
/// [`witness_deadline_for`]).
///
/// **Every fetch tries R2 first** when a source is configured. The bucket is the very store
/// the public gateway serves witnesses from, reached by a client that is bounded where the
/// gateway hop is not (connect timeout, capped attempts, [`R2_WITNESS_BUDGET_DIVISOR`]'s
/// half-budget share) and tolerant of far more parallelism than the shared gateway. At the
/// frontier the bucket can even lead the generator: the uploader and the generator's RPC
/// server publish from *different files* of the same generation run, so "the generator has
/// no file yet" says nothing about the bucket. A frontier probe usually misses — one fast 404 — and
/// every R2 failure falls back to the RPC chain below on the remaining deadline.
///
/// The RPC chain then routes by block age:
/// - **Recent block** (fewer than `local_window` blocks below the local tip, or tip unknown): the
///   full chain in order — the internal generator first, so near-tip witnesses stay on the fast
///   internal path.
/// - **Historical block**, with a declared generator and a fallback endpoint configured: the same
///   chain minus the generator, the guaranteed-miss probe [`DEFAULT_WITNESS_LOCAL_WINDOW`]
///   describes.
///
/// Uses the zero-validation light decode: the trace server never verifies the witness proof,
/// so the full decode's per-point elliptic-curve work bought nothing. The recorded size is
/// the light lower bound (excludes the never-decoded parent commitments).
// Two tips rather than one, because they answer different questions: `db_tip` routes and
// clamps the budget, while banding takes the higher of the two (see below). A params struct
// would add a type to keep in sync without encapsulating anything, as on
// `do_fetch_block_data` above.
#[allow(clippy::too_many_arguments)]
async fn fetch_witness(
    rpc_client: &RpcClient,
    cfg: &WitnessFetchConfig,
    r2_witness: Option<&R2WitnessSource>,
    db_tip: Option<u64>,
    chain_tip: u64,
    block_number: u64,
    block_hash: B256,
    deadline: Instant,
) -> DataProviderResult<(LightWitness, MptWitness)> {
    if let Some(r2) = r2_witness {
        // Neither observation alone is the chain tip, and each leads the other in a different
        // mode: `chain_tip` (the caller's `tip_hint`) only learns heights that by-number and
        // tag traffic reveal, so a server asked only for hashes or transactions never raises
        // it at all, while `db_tip` only learns what sync has ingested and falls behind
        // through a catch-up. Both are bounded by the real chain, so the higher is the better
        // estimate and a miss still bands on the safe side.
        let band = r2_band(chain_tip.max(db_tip.unwrap_or(0)), block_number);
        if let Some(witness) = try_r2_witness(r2, band, block_number, block_hash, deadline).await {
            return Ok(witness);
        }
    }

    let can_skip_generator = cfg.generator_first && rpc_client.witness_provider_count() >= 2;
    let (skip, source) = witness_route(can_skip_generator, db_tip, block_number, cfg.local_window);
    let metrics = WitnessSourceMetrics::new_for_source(source);
    let start = Instant::now();

    match rpc_client
        .get_witness_light_with_deadline_from(skip, block_number, block_hash, Some(deadline))
        .await
    {
        Ok(w) => {
            record_witness_success(&metrics, source, start, &w);
            Ok(w)
        }
        Err(e) => {
            metrics.record_request(false, start.elapsed().as_secs_f64());
            match &e {
                WitnessFetchError::Deadline(_) => {
                    let budget = deadline.saturating_duration_since(start);
                    // Attribution-grade context for the next timeout incident: the effective
                    // stage budget, the route taken, and whether the old-block clamp applied —
                    // the client only ever sees the generic `-32001` message.
                    warn!(
                        block_number,
                        block_hash = %block_hash,
                        source,
                        old_block = is_old_block(db_tip, block_number),
                        budget_ms = budget.as_millis() as u64,
                        elapsed_ms = start.elapsed().as_millis() as u64,
                        "Witness fetch deadline exceeded",
                    );
                }
                // A routing bug, not a timeout: no upstream attempt ran, so the deadline
                // warning and its budget fields would misattribute it.
                WitnessFetchError::NoProviderInRange { skip, configured } => {
                    error!(
                        block_number,
                        block_hash = %block_hash,
                        source,
                        skip,
                        configured,
                        "Witness route selected no configured provider",
                    );
                }
            }
            Err(e.into())
        }
    }
}

/// One R2 attempt for a witness, on its band's share of the remaining budget
/// ([`R2_FRONTIER_BUDGET_DIVISOR`] for the speculative frontier probe,
/// [`R2_WITNESS_BUDGET_DIVISOR`] otherwise). `None` on any failure — the caller falls
/// back to the RPC chain.
///
/// `band` ([`r2_band`]) also selects the metrics source label (`witness_r2_frontier`
/// inside the band vs `witness_r2` below it) and the `missing` classification: in-band, a
/// miss is the expected speculative-probe outcome, kept separable so its dominant miss
/// rate does not read as R2 health degrading; below the band the object must exist and a
/// miss feeds the `kind="missing"` bucket-integrity alarm.
async fn try_r2_witness(
    r2: &R2WitnessSource,
    band: R2Band,
    block_number: u64,
    block_hash: B256,
    deadline: Instant,
) -> Option<(LightWitness, MptWitness)> {
    let source = if band == R2Band::Frontier { "witness_r2_frontier" } else { "witness_r2" };
    // Only the historical band gets the half share: there R2 is primary and the object must
    // exist. A frontier probe is speculative, so it may not burn half a near-head budget.
    let divisor = if band == R2Band::Historical {
        R2_WITNESS_BUDGET_DIVISOR
    } else {
        R2_FRONTIER_BUDGET_DIVISOR
    };
    let now = Instant::now();
    let r2_deadline = now + deadline.saturating_duration_since(now) / divisor;
    let metrics = WitnessSourceMetrics::new_for_source(source);
    match r2.get_witness_light(block_number, block_hash, r2_deadline).await {
        Ok(witness) => {
            record_witness_success(&metrics, source, now, &witness);
            Some(witness)
        }
        Err(e) => {
            metrics.record_request(false, now.elapsed().as_secs_f64());
            if e.is_frontier_miss(band) {
                // The per-source counter above still records the miss (what the frontier
                // hit rate reads); only the `kind="missing"` alarm skips it.
                debug!(
                    block_number,
                    block_hash = %block_hash,
                    "Frontier witness not in R2 yet; trying the RPC chain",
                );
            } else {
                crate::metrics::record_r2_witness_error(e.kind());
                warn!(
                    block_number,
                    block_hash = %block_hash,
                    kind = e.kind(),
                    error = %e,
                    "R2 witness fetch failed, falling back to the RPC chain",
                );
            }
            None
        }
    }
}

/// Success-side witness bookkeeping shared by the R2 and RPC arms of the witness stage.
fn record_witness_success(
    metrics: &WitnessSourceMetrics,
    source: &'static str,
    start: Instant,
    witness: &(LightWitness, MptWitness),
) {
    metrics.record_request(true, start.elapsed().as_secs_f64());
    metrics.record_size(WitnessSizeBreakdown::new_light(&witness.0, &witness.1).total());
    DataSourceMetrics::new_for_source(source).record();
}

/// Free-function version of contract resolution so it can be called from the shared-future
/// pipeline without borrowing `DataProvider`.
async fn resolve_contracts_inner(
    rpc_client: &RpcClient,
    contract_cache: &ContractCache,
    code_hashes: &[B256],
    deadline: Instant,
) -> DataProviderResult<HashMap<B256, Bytecode>> {
    let (mut contracts, missing) = contract_cache.get(code_hashes)?;

    if missing.is_empty() {
        return Ok(contracts);
    }

    trace!(
        total = code_hashes.len(),
        from_cache = contracts.len(),
        missing = missing.len(),
        "Cache miss — fetching contracts from RPC"
    );

    // Per-attempt `eth_getCodeByHash` metrics land on the upstream attempt metrics via the
    // `TraceRpcMetrics` adapter inside `round_robin_with_backoff`.
    let fetched = rpc_client.get_codes_with_deadline(&missing, true, Some(deadline)).await?;

    let new_contracts: Vec<(B256, Bytecode)> = fetched.into_iter().collect();

    // Write-through: memory always, disk in local-cache mode. We don't fail the trace on
    // cache-insert errors; the request has already been served.
    if let Err(e) = contract_cache.insert(&new_contracts) {
        warn!(error = %e, count = new_contracts.len(), "Failed to persist fetched contracts to cache");
    }

    contracts.extend(new_contracts);
    Ok(contracts)
}

/// Resolved block coordinates of a mined transaction.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TxLocation {
    /// Canonical hash of the block containing the transaction.
    pub block_hash: B256,
    /// Optional block number reported alongside the transaction lookup.
    pub block_number: Option<u64>,
    /// Zero-based index of the transaction within its block.
    pub tx_index: usize,
}

/// Verifies that `tx_hash` is present in `block`, checking `hinted_index` first and falling back
/// to a linear scan if the transaction sits at a different index within the same block.
pub(crate) fn verify_tx_index(
    block: &Block<Transaction>,
    tx_hash: B256,
    hinted_index: usize,
) -> DataProviderResult<usize> {
    let BlockTransactions::Full(txs) = &block.transactions else {
        return Err(eyre::eyre!("block {} missing full transactions", block.header.hash).into());
    };
    if txs.get(hinted_index).is_some_and(|tx| tx.inner.tx_hash() == tx_hash) {
        return Ok(hinted_index);
    }
    if let Some(actual) = txs.iter().position(|tx| tx.inner.tx_hash() == tx_hash) {
        warn!(block_hash = %block.header.hash, %tx_hash, hinted_index, actual, "Transaction index differed from upstream hint");
        return Ok(actual);
    }
    Err(eyre::eyre!("transaction {tx_hash} not found in block {}", block.header.hash).into())
}

/// In-memory-only [`ContractStore`] used as [`ContractCache`]'s backing store in
/// stateless mode (no `--data-dir`).
///
/// Reads always return "everything missing" so the cache falls back to RPC; writes
/// silently drop — the cache's own in-memory layer is the only persistence in this mode.
pub(crate) struct NoopContractStore;

impl ContractStore for NoopContractStore {
    fn get_contracts(&self, hashes: &[B256]) -> StoreResult<(HashMap<B256, Bytecode>, Vec<B256>)> {
        Ok((HashMap::default(), hashes.to_vec()))
    }

    fn add_contracts(&self, _codes: &[(B256, Bytecode)]) -> StoreResult<()> {
        Ok(())
    }
}

/// Test fixtures shared with `chain_sync`, `rpc::service`, and
/// `tracing_executor` unit tests; the [`BlockStore`] stub lives in
/// `server_db::test_support`, next to the trait.
#[cfg(test)]
pub(crate) mod test_support;

#[cfg(test)]
mod tests;
