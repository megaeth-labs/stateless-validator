//! Tiered block-data provider (memory cache -> local DB -> single-flight RPC + R2 witness).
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
use alloy_rpc_types_eth::{Block, BlockId, BlockNumberOrTag};
use dashmap::DashMap;
use futures::{FutureExt, future::Shared};
use op_alloy_rpc_types::Transaction;
use quick_cache::{
    UnitWeighter,
    sync::{Cache, DefaultLifecycle},
};
use revm::state::Bytecode;
use rustc_hash::FxBuildHasher;
use stateless_common::{
    CodeFetchError, R2Band, R2WitnessTransport, RpcClient, RpcDeadlineExceeded, WitnessFetchError,
    WitnessSizeBreakdown, decode_witness_payload_executor, r2_band,
};
#[cfg(test)]
use stateless_core::LightWitness;
use stateless_core::{
    ContractStore, LightWitnessExecutor, StoreResult, db::StoreError, withdrawals::MptWitness,
};
use stateless_db::ContractCache;
use tracing::{debug, error, instrument, trace, warn};

pub use crate::block_data_cache::BlockData;
use crate::{block_data_cache::BlockDataCache, metrics::CacheStats, server_db::BlockStore};
pub const DEFAULT_WITNESS_TIMEOUT_SECS: u64 = 8;
pub const DEFAULT_WITNESS_LOCAL_WINDOW: u64 = 4096;
pub const DEFAULT_BLOCK_FETCH_TIMEOUT_SECS: u64 = 13;
pub const DEFAULT_CANONICAL_HASH_MEMO_CAPACITY: u64 = 8_000_000;
pub(crate) const SLOW_STAGE_THRESHOLD_MS: u128 = 1000;
const CANONICAL_MEMO_MIN_DEPTH: u64 = 64;
const TIP_SEED_MIN_INTERVAL: Duration = Duration::from_secs(30);
const TIP_SEED_TIMEOUT: Duration = Duration::from_secs(1);
fn rec_hash_res(src: &'static str, out: &'static str) {
    ::metrics::counter!("debug_trace_canonical_hash_resolution_total", "source" => src, "outcome" => out).increment(1);
}
fn rec_witness_req(source: &'static str, ok: bool, dur: f64) {
    ::metrics::counter!("debug_trace.witness_requests_total", "source" => source).increment(1);
    if !ok {
        ::metrics::counter!("debug_trace.witness_errors_total", "source" => source).increment(1);
    }
    ::metrics::histogram!("debug_trace.witness_duration_seconds", "source" => source).record(dur);
}
#[derive(Clone, Copy)]
pub(crate) struct WitnessFetchConfig {
    pub witness_timeout: Duration,
    pub old_block_witness_timeout: Duration,
    pub local_window: u64,
    pub generator_first: bool,
}
#[cfg(test)]
impl WitnessFetchConfig {
    pub fn with_defaults(secs: u64) -> Self {
        let d = Duration::from_secs(secs);
        Self {
            witness_timeout: d,
            old_block_witness_timeout: d,
            local_window: DEFAULT_WITNESS_LOCAL_WINDOW,
            generator_first: false,
        }
    }
}
#[derive(Debug, Clone, Copy)]
pub enum TimeoutStage {
    Witness,
    Block,
}
impl std::fmt::Display for TimeoutStage {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Self::Witness => "witness",
            Self::Block => "block",
        })
    }
}
#[derive(Debug, Clone, thiserror::Error)]
pub enum DataProviderError {
    #[error("transaction {0} not found")]
    TransactionNotFound(B256),
    #[error("transaction {0} is pending")]
    TransactionPending(B256),
    #[error("block tag {0} not supported")]
    UnsupportedBlockTag(BlockNumberOrTag),
    #[error("{stage} fetch exceeded deadline after {elapsed:?}")]
    Timeout { stage: TimeoutStage, elapsed: Duration },
    #[error(transparent)]
    Internal(Arc<eyre::Error>),
}
impl From<eyre::Error> for DataProviderError {
    fn from(e: eyre::Error) -> Self {
        Self::Internal(Arc::new(e))
    }
}
impl From<StoreError> for DataProviderError {
    fn from(e: StoreError) -> Self {
        eyre::eyre!(e).into()
    }
}
impl From<RpcDeadlineExceeded> for DataProviderError {
    fn from(e: RpcDeadlineExceeded) -> Self {
        let stage = if matches!(e.method, stateless_common::RpcMethod::MegaGetBlockWitness) {
            TimeoutStage::Witness
        } else {
            TimeoutStage::Block
        };
        Self::Timeout { stage, elapsed: e.elapsed }
    }
}
macro_rules! from_deadline_err {
    ($($t:ident),*) => {$(impl From<$t> for DataProviderError {
        fn from(e: $t) -> Self { match e { $t::Deadline(d) => d.into(), o => eyre::eyre!("{o}").into() } }
    })*};
}
from_deadline_err!(WitnessFetchError, CodeFetchError);
pub type DataProviderResult<T> = std::result::Result<T, DataProviderError>;
type BlockDataFuture =
    Shared<Pin<Box<dyn Future<Output = DataProviderResult<Arc<BlockData>>> + Send>>>;
struct InFlightGuard<'a>(&'a DashMap<B256, BlockDataFuture, FxBuildHasher>, B256);
impl Drop for InFlightGuard<'_> {
    fn drop(&mut self) {
        self.0.remove(&self.1);
    }
}
type HashMemoCache = Cache<u64, B256, UnitWeighter, FxBuildHasher, DefaultLifecycle<u64, B256>>;
#[derive(Clone)]
pub(crate) struct CanonicalHashMemo(Arc<HashMemoCache>);
impl CanonicalHashMemo {
    pub(crate) fn new(cap: usize) -> Self {
        Self(Arc::new(Cache::with(
            cap,
            cap as u64,
            UnitWeighter,
            FxBuildHasher,
            DefaultLifecycle::default(),
        )))
    }
    pub(crate) fn get(&self, n: &u64) -> Option<B256> {
        self.0.get(n)
    }
    pub(crate) fn insert(&self, n: u64, h: B256) {
        self.0.insert(n, h);
    }
    pub(crate) fn clear(&self) {
        self.0.clear();
    }
    pub(crate) fn on_reorg(&self, depth: u64) {
        if depth >= CANONICAL_MEMO_MIN_DEPTH {
            warn!(depth, "Deep reorg; clearing the canonical-hash memo");
            self.0.clear();
        }
    }
}
#[derive(Clone)]
struct FetchDeps {
    rpc: Arc<RpcClient>,
    db: Option<Arc<dyn BlockStore>>,
    bdc: Option<Arc<BlockDataCache>>,
    cc: Arc<ContractCache>,
    wcfg: WitnessFetchConfig,
    r2: Option<Arc<R2WitnessTransport>>,
}
pub(crate) struct DataProvider {
    deps: FetchDeps,
    last_seen_db_tip: AtomicU64,
    block_fetch_timeout: Duration,
    in_flight: DashMap<B256, BlockDataFuture, FxBuildHasher>,
    canonical_hash_memo: CanonicalHashMemo,
    tip_hint: AtomicU64,
    tip_seed_next: Mutex<Instant>,
}
impl DataProvider {
    pub fn new(
        rpc: Arc<RpcClient>,
        db: Option<Arc<dyn BlockStore>>,
        bdc: Option<Arc<BlockDataCache>>,
        cc: Arc<ContractCache>,
        wcfg: WitnessFetchConfig,
        block_fetch_timeout: Duration,
        memo_cap: usize,
    ) -> Self {
        Self {
            deps: FetchDeps { rpc, db, bdc, cc, wcfg, r2: None },
            last_seen_db_tip: AtomicU64::new(u64::MAX),
            block_fetch_timeout,
            in_flight: DashMap::with_hasher(FxBuildHasher),
            canonical_hash_memo: CanonicalHashMemo::new(memo_cap),
            tip_hint: AtomicU64::new(0),
            tip_seed_next: Mutex::new(Instant::now()),
        }
    }
    pub fn with_r2_witness(mut self, r2: Option<Arc<R2WitnessTransport>>) -> Self {
        self.deps.r2 = r2;
        self
    }
    pub fn block_data_cache_stats(&self) -> Option<CacheStats> {
        self.deps.bdc.as_ref().map(|c| c.stats())
    }
    pub fn evict_block_data(&self, h: &B256) -> bool {
        self.deps.bdc.as_ref().is_some_and(|c| c.remove(h))
    }
    pub(crate) fn canonical_hash_memo(&self) -> CanonicalHashMemo {
        self.canonical_hash_memo.clone()
    }
    fn observe_tip(&self, n: u64) {
        self.tip_hint.fetch_max(n, Ordering::Relaxed);
    }
    fn permit_reserve(&self) -> Duration {
        permit_reserve(self.deps.wcfg.witness_timeout, self.block_fetch_timeout)
    }
    pub(crate) fn fetch_deadline(&self) -> Instant {
        Instant::now() + self.block_fetch_timeout
    }
    pub(crate) fn permit_cutoff(&self, dl: Instant) -> Instant {
        dl.checked_sub(self.permit_reserve()).unwrap_or_else(Instant::now)
    }
    pub(crate) fn max_permit_wait(&self) -> Duration {
        self.block_fetch_timeout.saturating_sub(self.permit_reserve())
    }
    async fn seed_tip_from_upstream(&self, dl: Instant) {
        let now = Instant::now();
        {
            let mut next = self.tip_seed_next.lock().unwrap();
            if now < *next {
                return;
            }
            *next = now + TIP_SEED_MIN_INTERVAL;
        }
        match self
            .deps
            .rpc
            .get_latest_block_number_best_effort(Some(dl.min(now + TIP_SEED_TIMEOUT)))
            .await
        {
            Ok(tip) => {
                rec_hash_res("tip_seed", "ok");
                self.observe_tip(tip);
            }
            Err(e) => {
                rec_hash_res("tip_seed", "error");
                debug!(error = %e, "Upstream tip seed failed");
            }
        }
    }
    pub(crate) async fn resolve_canonical_hash(
        &self,
        num: u64,
        dl: Instant,
    ) -> DataProviderResult<B256> {
        if let Some(db) = &self.deps.db {
            match db.get_block_hash(num) {
                Ok(Some(h)) => {
                    rec_hash_res("db", "ok");
                    return Ok(h);
                }
                Ok(None) => rec_hash_res("db", "miss"),
                Err(e) => {
                    rec_hash_res("db", "error");
                    warn!(block_number = num, error = %e, "Local canonical-hash read failed");
                }
            }
        }
        if let Some(h) = self.canonical_hash_memo.get(&num) {
            rec_hash_res("memo", "ok");
            return Ok(h);
        }
        rec_hash_res("memo", "miss");
        let hdr = self
            .deps
            .rpc
            .get_header_with_deadline(
                BlockId::Number(BlockNumberOrTag::Number(num)),
                true,
                Some(dl),
            )
            .await
            .inspect(|_| rec_hash_res("upstream", "ok"))
            .inspect_err(|_| rec_hash_res("upstream", "error"))?;
        self.observe_tip(hdr.number);
        let gate = |hint: u64| num < hint.saturating_sub(CANONICAL_MEMO_MIN_DEPTH);
        if !gate(self.tip_hint.load(Ordering::Relaxed)) {
            match db_tip_height(self.deps.db.as_deref()) {
                Some(tip) => self.observe_tip(tip),
                None => self.seed_tip_from_upstream(dl).await,
            }
        }
        if gate(self.tip_hint.load(Ordering::Relaxed)) {
            self.canonical_hash_memo.insert(num, hdr.hash);
        }
        Ok(hdr.hash)
    }
    pub async fn get_block_data_by_hash(
        &self,
        h: B256,
        dl: Instant,
    ) -> DataProviderResult<Arc<BlockData>> {
        self.get_block_data(h, None, dl).await
    }
    pub(crate) async fn get_block_data(
        &self,
        h: B256,
        known: Option<u64>,
        dl: Instant,
    ) -> DataProviderResult<Arc<BlockData>> {
        let data = self.get_block_data_tiered(h, known, dl).await?;
        check_known_number(&data.block, h, known)?;
        Ok(data)
    }
    async fn get_block_data_tiered(
        &self,
        h: B256,
        known: Option<u64>,
        dl: Instant,
    ) -> DataProviderResult<Arc<BlockData>> {
        if let Some(c) = &self.deps.bdc &&
            let Some(d) = c.get(&h)
        {
            ::metrics::counter!("debug_trace.block_data_fetches_total", "source" => "memory")
                .increment(1);
            ::metrics::counter!("debug_trace.single_flight_total", "type" => "bypassed")
                .increment(1);
            let tip = self.last_seen_db_tip.load(Ordering::Relaxed);
            if tip != u64::MAX {
                ::metrics::histogram!("debug_trace.block_distance_from_tip", "scope" => "chain_sync").record(tip.saturating_sub(d.block.header.number) as f64);
            }
            return Ok(d);
        }
        if let Some(db) = &self.deps.db &&
            let Some(d) = self.get_from_db(Arc::clone(db), h, known, dl).await?
        {
            ::metrics::counter!("debug_trace.block_data_fetches_total", "source" => "db")
                .increment(1);
            ::metrics::counter!("debug_trace.single_flight_total", "type" => "bypassed")
                .increment(1);
            self.record_block_distance(d.block.header.number);
            let d = Arc::new(d);
            if let Some(c) = &self.deps.bdc {
                c.insert(h, Arc::clone(&d));
            }
            return Ok(d);
        }
        let d = self.fetch_single_flight(h, known, dl).await?;
        self.record_block_distance(d.block.header.number);
        Ok(d)
    }
    #[instrument(skip(self), name = "get_block_data_for_tx", fields(tx_hash = %tx_hash))]
    pub async fn get_block_data_for_tx(
        &self,
        tx_hash: B256,
        dl: Instant,
    ) -> DataProviderResult<(Arc<BlockData>, usize)> {
        let (tx, bh) = self
            .deps
            .rpc
            .get_transaction_by_hash_with_deadline(tx_hash, Some(dl))
            .await?
            .map_err(|_| DataProviderError::TransactionPending(tx_hash))?
            .ok_or(DataProviderError::TransactionNotFound(tx_hash))?;
        let idx =
            tx.transaction_index.ok_or(DataProviderError::TransactionPending(tx_hash))? as usize;
        Ok((self.get_block_data(bh, tx.block_number, dl).await?, idx))
    }
    pub async fn resolve_block_number(
        &self,
        tag: BlockNumberOrTag,
        dl: Instant,
    ) -> DataProviderResult<(u64, Option<B256>)> {
        match tag {
            BlockNumberOrTag::Number(n) => Ok((n, None)),
            BlockNumberOrTag::Earliest => Ok((0, None)),
            BlockNumberOrTag::Pending => Err(DataProviderError::UnsupportedBlockTag(tag)),
            BlockNumberOrTag::Latest | BlockNumberOrTag::Finalized | BlockNumberOrTag::Safe => {
                let hdr = self
                    .deps
                    .rpc
                    .get_header_with_deadline(BlockId::Number(tag), true, Some(dl))
                    .await
                    .inspect_err(|_| rec_hash_res("tag", "error"))?;
                rec_hash_res("tag", "ok");
                self.observe_tip(hdr.number);
                if matches!(tag, BlockNumberOrTag::Finalized) {
                    self.canonical_hash_memo.insert(hdr.number, hdr.hash);
                }
                Ok((hdr.number, Some(hdr.hash)))
            }
        }
    }
    fn record_block_distance(&self, n: u64) {
        if let Some(tip) = db_tip_height(self.deps.db.as_deref()) {
            self.last_seen_db_tip.store(tip, Ordering::Relaxed);
            ::metrics::histogram!("debug_trace.block_distance_from_tip", "scope" => "chain_sync")
                .record(tip.saturating_sub(n) as f64);
        }
    }
    async fn get_from_db(
        &self,
        db: Arc<dyn BlockStore>,
        h: alloy_primitives::BlockHash,
        known: Option<u64>,
        dl: Instant,
    ) -> DataProviderResult<Option<BlockData>> {
        let start = Instant::now();
        let read = tokio::task::spawn_blocking(move || db.get_block_and_witness(h))
            .await
            .map_err(|e| eyre::eyre!("DB read task panicked: {e}"))?;
        let (block, witness) = match read {
            Ok(v) => v,
            Err(StoreError::MissingData { .. }) => return Ok(None),
            Err(e) => {
                warn!(block_hash = %h, error = %e, "Local DB read failed; falling back");
                return Ok(None);
            }
        };
        check_known_number(&block, h, known)?;
        let db_read = start.elapsed();
        ::metrics::histogram!("debug_trace.db_read_duration_seconds", "scope" => "chain_sync")
            .record(db_read.as_secs_f64());
        let c_start = Instant::now();
        let hashes = crate::tracing_executor::extract_code_hashes(&witness);
        let contracts = resolve_contracts_inner(&self.deps.rpc, &self.deps.cc, &hashes, dl).await?;
        let c_ms = c_start.elapsed().as_millis();
        if db_read.as_millis().max(c_ms) >= SLOW_STAGE_THRESHOLD_MS {
            warn!(block_number = block.header.number, block_hash = %h, db_read_ms = db_read.as_millis() as u64, fetch_contracts_ms = c_ms as u64, "get_block_data_from_db slow stages detected");
        }
        Ok(Some(BlockData::new(block, witness, contracts)))
    }
    async fn fetch_single_flight(
        &self,
        h: B256,
        known: Option<u64>,
        dl: Instant,
    ) -> DataProviderResult<Arc<BlockData>> {
        let (shared, _guard) = match self.in_flight.entry(h) {
            dashmap::Entry::Occupied(occ) => {
                let fut = occ.get().clone();
                drop(occ);
                ::metrics::counter!("debug_trace.single_flight_total", "type" => "coalesced")
                    .increment(1);
                return fut.await;
            }
            dashmap::Entry::Vacant(vac) => {
                let (deps, tip) = (self.deps.clone(), self.tip_hint.load(Ordering::Relaxed));
                let fut: Pin<Box<dyn Future<Output = DataProviderResult<Arc<BlockData>>> + Send>> =
                    Box::pin(async move {
                        let data = Arc::new(do_fetch_block_data(&deps, tip, h, known, dl).await?);
                        if let Some(cache) = &deps.bdc {
                            cache.insert(h, Arc::clone(&data));
                        }
                        Ok(data)
                    });
                let shared = fut.shared();
                vac.insert(shared.clone());
                (shared, InFlightGuard(&self.in_flight, h))
            }
        };
        ::metrics::counter!("debug_trace.single_flight_total", "type" => "new").increment(1);
        shared.await
    }
}
async fn do_fetch_block_data(
    d: &FetchDeps,
    tip: u64,
    h: B256,
    known: Option<u64>,
    dl: Instant,
) -> DataProviderResult<BlockData> {
    let (t0, db_tip) = (Instant::now(), db_tip_height(d.db.as_deref()));
    let witness_arm = async {
        let s = Instant::now();
        let (n, hdr_ms) = match known {
            Some(n) => (n, 0),
            None => {
                let hdr = d
                    .rpc
                    .get_header_with_deadline(BlockId::Hash(h.into()), false, Some(dl))
                    .await?;
                (hdr.number, s.elapsed().as_millis())
            }
        };
        let w_dl = (Instant::now() + witness_budget(db_tip, n, &d.wcfg)).min(dl);
        let w = fetch_witness(&d.rpc, &d.wcfg, d.r2.as_deref(), db_tip, tip, n, h, w_dl).await?;
        Ok::<_, DataProviderError>((n, hdr_ms, w, s.elapsed()))
    };
    let block_arm = async {
        let s = Instant::now();
        let blk = d
            .rpc
            .get_block_with_deadline(BlockId::Hash(h.into()), true, Some(dl))
            .await
            .map_err(DataProviderError::from)?;
        check_known_number(&blk, h, known)?;
        Ok((blk, s.elapsed()))
    };
    let ((n, hdr_ms, (witness, _), w_el), (block, b_el)) =
        tokio::try_join!(witness_arm, block_arm)?;
    let w_ms = w_el.as_millis().saturating_sub(hdr_ms);
    check_known_number(&block, h, Some(n))?;
    let b_ms = b_el.as_millis();
    let cs = Instant::now();
    let hashes = witness.code_hashes();
    let contracts = resolve_contracts_inner(&d.rpc, &d.cc, &hashes, dl).await?;
    let c_ms = cs.elapsed().as_millis();
    if hdr_ms.max(w_ms).max(b_ms).max(c_ms) >= SLOW_STAGE_THRESHOLD_MS {
        warn!(block_number = n, block_hash = %h, tx_count = block.transactions.len(), fetch_header_ms = hdr_ms as u64, fetch_witness_ms = w_ms as u64, fetch_full_block_ms = b_ms as u64, fetch_contracts_ms = c_ms as u64, total_ms = t0.elapsed().as_millis() as u64, "do_fetch_block_data slow stages detected");
    }
    Ok(BlockData { block, witness, contracts })
}
fn check_known_number(
    b: &Block<Transaction>,
    h: B256,
    known: Option<u64>,
) -> DataProviderResult<()> {
    if let Some(n) = known &&
        b.header.number != n
    {
        return Err(
            eyre::eyre!("block {h} is at height {}, not the supplied {n}", b.header.number).into()
        );
    }
    Ok(())
}
fn db_tip_height(db: Option<&dyn BlockStore>) -> Option<u64> {
    db.and_then(|d| d.get_canonical_tip().ok().flatten().map(|t| t.block_number))
}
fn permit_reserve(w: Duration, b: Duration) -> Duration {
    if w < b { w } else { b / 2 }
}
fn witness_budget(db_tip: Option<u64>, n: u64, cfg: &WitnessFetchConfig) -> Duration {
    if db_tip.is_some_and(|t| n <= t) {
        cfg.witness_timeout.min(cfg.old_block_witness_timeout)
    } else {
        cfg.witness_timeout
    }
}
fn witness_route(can_skip: bool, db_tip: Option<u64>, n: u64, win: u64) -> (usize, &'static str) {
    let hist = matches!((db_tip, n.checked_add(win)), (Some(t), Some(h)) if h <= t);
    if can_skip && hist { (1, "witness_historical") } else { (0, "witness_generator") }
}
#[allow(clippy::too_many_arguments)]
async fn fetch_witness(
    rpc: &RpcClient,
    cfg: &WitnessFetchConfig,
    r2_witness: Option<&R2WitnessTransport>,
    db_tip: Option<u64>,
    tip: u64,
    n: u64,
    h: B256,
    dl: Instant,
) -> DataProviderResult<(LightWitnessExecutor, MptWitness)> {
    if let Some(r2) = r2_witness {
        let band = r2_band(tip.max(db_tip.unwrap_or(0)), n);
        let (src, div) = if band == R2Band::Frontier {
            ("witness_r2_frontier", 8u32)
        } else {
            ("witness_r2", 2u32)
        };
        let now = Instant::now();
        let r2_dl = Some(now + dl.saturating_duration_since(now) / div);
        match r2
            .fetch_and_decode(
                n,
                h,
                3,
                r2_dl,
                r2_dl,
                || ::metrics::counter!("debug_trace_r2_witness_retries_total").increment(1),
                decode_witness_payload_executor,
            )
            .await
        {
            Ok((w, qw)) => {
                ::metrics::histogram!("debug_trace_r2_witness_queue_wait_seconds")
                    .record(qw.as_secs_f64());
                record_witness_success(src, now, &w);
                return Ok(w);
            }
            Err(e) => {
                rec_witness_req(src, false, now.elapsed().as_secs_f64());
                if e.is_frontier_miss(band) {
                    debug!(block_number = n, block_hash = %h, "Frontier witness not in R2 yet");
                } else {
                    ::metrics::counter!("debug_trace_r2_witness_errors_total", "kind" => e.kind())
                        .increment(1);
                    warn!(block_number = n, block_hash = %h, kind = e.kind(), error = %e, "R2 witness fetch failed");
                }
            }
        }
    }
    let (skip, src) = witness_route(
        cfg.generator_first && rpc.witness_provider_count() >= 2,
        db_tip,
        n,
        cfg.local_window,
    );
    let t0 = Instant::now();
    match rpc.get_witness_executor_with_deadline_from(skip, n, h, Some(dl)).await {
        Ok(w) => {
            record_witness_success(src, t0, &w);
            Ok(w)
        }
        Err(e) => {
            rec_witness_req(src, false, t0.elapsed().as_secs_f64());
            match &e {
                WitnessFetchError::Deadline(_) => {
                    warn!(block_number = n, block_hash = %h, source = src, old_block = db_tip.is_some_and(|t| n <= t), elapsed_ms = t0.elapsed().as_millis() as u64, "Witness fetch deadline exceeded")
                }
                WitnessFetchError::NoProviderInRange { skip, configured } => {
                    error!(block_number = n, block_hash = %h, source = src, skip, configured, "Witness route selected no configured provider")
                }
            }
            Err(e.into())
        }
    }
}
fn record_witness_success(
    src: &'static str,
    start: Instant,
    w: &(LightWitnessExecutor, MptWitness),
) {
    rec_witness_req(src, true, start.elapsed().as_secs_f64());
    ::metrics::histogram!("debug_trace.witness_bytes", "source" => src)
        .record(WitnessSizeBreakdown::new_light_executor(&w.0, &w.1).total() as f64);
    ::metrics::counter!("debug_trace.block_data_fetches_total", "source" => src).increment(1);
}
async fn resolve_contracts_inner(
    rpc: &RpcClient,
    cc: &ContractCache,
    hashes: &[B256],
    dl: Instant,
) -> DataProviderResult<HashMap<B256, Bytecode>> {
    let (mut contracts, missing) = cc.get(hashes)?;
    if missing.is_empty() {
        return Ok(contracts);
    }
    trace!(total = hashes.len(), missing = missing.len(), "Fetching missing contracts");
    let new_codes: Vec<_> =
        rpc.get_codes_with_deadline(&missing, true, Some(dl)).await?.into_iter().collect();
    if let Err(e) = cc.insert(&new_codes) {
        warn!(error = %e, count = new_codes.len(), "Failed to persist contracts to cache");
    }
    contracts.extend(new_codes);
    Ok(contracts)
}
pub(crate) struct NoopContractStore;
impl ContractStore for NoopContractStore {
    fn get_contracts(&self, hashes: &[B256]) -> StoreResult<(HashMap<B256, Bytecode>, Vec<B256>)> {
        Ok((HashMap::default(), hashes.to_vec()))
    }
    fn add_contracts(&self, _: &[(B256, Bytecode)]) -> StoreResult<()> {
        Ok(())
    }
}

#[cfg(test)]
pub(crate) mod test_support;
#[cfg(test)]
mod tests;
