use std::{
    collections::BTreeMap,
    sync::{
        Arc, Mutex,
        atomic::{AtomicU64, AtomicUsize, Ordering},
    },
    time::Duration,
};

use alloy_primitives::{B256, BlockHash, BlockNumber, map::HashMap};
use eyre::{Result, anyhow};
use tokio::sync::oneshot;
use tokio_util::sync::CancellationToken;

use super::{
    BlockFetcher, BlockProcessor, DivergenceError, ErrorAction, PipelineConfig, PipelineHooks,
    PipelineOutcome, ProcessedBlock, ReorgResolution, ReorgResolver, WorkerResult,
    advancer::{BisectResolver, chain_advancer},
    block_fetcher, find_divergence_point, run_pipeline, spawn_workers,
};
use crate::{ChainStore, DivergenceLookups, StoreResult, db::BlockMeta};
#[derive(Clone, Debug)]
struct MockBlock {
    number: u64,
    hash: BlockHash,
    parent: BlockHash,
    state_root: B256,
    fail_continuity: bool,
}
impl ProcessedBlock for MockBlock {
    fn block_number(&self) -> BlockNumber {
        self.number
    }
    fn block_hash(&self) -> BlockHash {
        self.hash
    }
    fn parent_hash(&self) -> BlockHash {
        self.parent
    }
    fn to_block_meta(&self) -> BlockMeta {
        BlockMeta {
            block_number: self.number,
            block_hash: self.hash,
            post_state_root: self.state_root,
            post_withdrawals_root: B256::ZERO,
        }
    }
    fn verify_continuity(&self, _: &BlockMeta) -> Result<()> {
        if self.fail_continuity { Err(anyhow!("state root mismatch")) } else { Ok(()) }
    }
}
struct NoopHooks;
impl PipelineHooks for NoopHooks {
    type Output = MockBlock;
}
struct MockStore {
    chain: Mutex<BTreeMap<u64, BlockMeta>>,
    anchor: BlockMeta,
    hash_reads: AtomicUsize,
}
impl MockStore {
    fn new(anchor: BlockMeta) -> Self {
        Self {
            chain: Mutex::new(BTreeMap::from([(anchor.block_number, anchor.clone())])),
            anchor,
            hash_reads: AtomicUsize::new(0),
        }
    }
}
impl ChainStore for MockStore {
    fn get_canonical_tip(&self) -> StoreResult<Option<BlockMeta>> {
        Ok(self.chain.lock().unwrap().values().next_back().cloned())
    }
    fn get_anchor(&self) -> StoreResult<Option<BlockMeta>> {
        Ok(Some(self.anchor.clone()))
    }
    fn advance_chain(&self, blocks: &[BlockMeta]) -> StoreResult<()> {
        let mut c = self.chain.lock().unwrap();
        for b in blocks {
            c.insert(b.block_number, b.clone());
        }
        Ok(())
    }
    fn get_block_hash(&self, n: BlockNumber) -> StoreResult<Option<BlockHash>> {
        self.hash_reads.fetch_add(1, Ordering::SeqCst);
        Ok(self.chain.lock().unwrap().get(&n).map(|m| m.block_hash))
    }
    fn rollback_chain(&self, to: BlockNumber) -> StoreResult<()> {
        self.chain.lock().unwrap().retain(|&n, _| n <= to);
        Ok(())
    }
    fn reset_to_anchor(&self, a: &BlockMeta) -> StoreResult<()> {
        let mut c = self.chain.lock().unwrap();
        c.clear();
        c.insert(a.block_number, a.clone());
        Ok(())
    }
}
impl DivergenceLookups for MockStore {
    fn get_hash(&self, n: BlockNumber) -> StoreResult<Option<BlockHash>> {
        ChainStore::get_block_hash(self, n)
    }
    fn get_earliest(&self) -> StoreResult<Option<(BlockNumber, BlockHash)>> {
        Ok(self.chain.lock().unwrap().first_key_value().map(|(&n, m)| (n, m.block_hash)))
    }
}
struct FlexFetcher {
    hashes: HashMap<u64, BlockHash>,
    latest: u64,
    stuck: Option<u64>,
    highest: Arc<AtomicU64>,
    gate: tokio::sync::Mutex<Option<(u64, oneshot::Receiver<()>)>>,
}
impl FlexFetcher {
    fn hashes(hashes: HashMap<u64, BlockHash>) -> Self {
        let latest = *hashes.keys().max().unwrap_or(&0);
        Self {
            hashes,
            latest,
            stuck: None,
            highest: Arc::default(),
            gate: tokio::sync::Mutex::new(None),
        }
    }
    fn seq(latest: u64, stuck: Option<u64>, gate: Option<(u64, oneshot::Receiver<()>)>) -> Self {
        Self {
            hashes: HashMap::default(),
            latest,
            stuck,
            highest: Arc::default(),
            gate: tokio::sync::Mutex::new(gate),
        }
    }
}
impl BlockFetcher for FlexFetcher {
    type Output = MockBlock;
    async fn fetch(&self, bn: u64) -> Result<MockBlock> {
        self.highest.fetch_max(bn, Ordering::Relaxed);
        let rx = {
            let mut g = self.gate.lock().await;
            if g.as_ref().is_some_and(|(n, _)| *n == bn) { g.take().map(|(_, r)| r) } else { None }
        };
        if let Some(rx) = rx {
            let _ = rx.await;
        }
        if self.stuck == Some(bn) { Err(anyhow!("stuck")) } else { Ok(mk_blk(bn, mk_hash(bn - 1))) }
    }
    async fn latest_block_number(&self) -> Result<u64> {
        Ok(self.latest)
    }
    async fn block_hash(&self, n: u64) -> Result<BlockHash> {
        if self.hashes.is_empty() && n <= self.latest {
            Ok(mk_hash(n))
        } else {
            self.hashes.get(&n).copied().ok_or_else(|| anyhow!("Block {n} not found"))
        }
    }
    async fn latest_block_meta(&self) -> Result<BlockMeta> {
        Ok(mk_tip(self.latest))
    }
}
#[derive(Debug, thiserror::Error)]
#[error("{0}")]
struct TestError(String);
fn mk_hash(n: u64) -> BlockHash {
    BlockHash::from([n as u8; 32])
}
fn mk_blk(n: u64, parent: BlockHash) -> MockBlock {
    MockBlock {
        number: n,
        hash: mk_hash(n),
        parent,
        state_root: B256::from([n as u8 + 1; 32]),
        fail_continuity: false,
    }
}
fn mk_tip(n: u64) -> BlockMeta {
    mk_blk(n, mk_hash(n.saturating_sub(1))).to_block_meta()
}
struct FloorResolver(u64);
impl<F: BlockFetcher, S: Send + Sync> ReorgResolver<F, S> for FloorResolver {
    async fn resolve(&self, _: &F, _: &S, _: u64) -> Result<ReorgResolution> {
        Ok(ReorgResolution::Floor(self.0))
    }
}
type AdvStep = std::result::Result<MockBlock, (String, ErrorAction)>;
async fn run_adv<R: ReorgResolver<FlexFetcher, MockStore>>(
    tip: BlockMeta,
    rpc: HashMap<u64, BlockHash>,
    blocks: Vec<AdvStep>,
    resolver: &R,
) -> (Result<PipelineOutcome>, Arc<MockStore>) {
    let (store, (tx, rx)) = (Arc::new(MockStore::new(tip.clone())), kanal::bounded(16));
    let atx = tx.to_async();
    for b in blocks {
        let m: WorkerResult<MockBlock> =
            b.map_err(|(msg, act)| (Arc::new(TestError(msg)) as _, act));
        atx.send(m).await.unwrap();
    }
    drop(atx);
    let res = chain_advancer(
        &FlexFetcher::hashes(rpc),
        store.clone(),
        Arc::new(NoopHooks),
        resolver,
        rx,
        tip,
        CancellationToken::new(),
    )
    .await;
    (res, store)
}
#[test]
fn config_and_trait_defaults() {
    let (cfg, cpus) = (PipelineConfig::default(), num_cpus::get_physical());
    assert_eq!(
        (
            cfg.concurrent_workers,
            cfg.channel_capacity(),
            cfg.fetcher_max_in_flight(),
            cfg.tip_buffer
        ),
        (cpus, 2 * cpus, 2 * cpus, 0)
    );
    assert!(cfg.stale_reset_threshold.is_none());
    let mut cfg = PipelineConfig { tip_buffer: 1000, ..Default::default() };
    assert!(cfg.validate().is_ok());
    cfg.stale_reset_threshold = Some(1000);
    assert!(cfg.validate().is_err());
    cfg.tip_buffer = 999;
    assert!(cfg.validate().is_ok());
    let tip = mk_tip(10);
    mk_blk(10, mk_hash(9)).verify_continuity(&mk_tip(9)).unwrap();
    let _ = (
        NoopHooks.pre_advance(&[]).unwrap(),
        NoopHooks.post_advance(&tip).unwrap(),
        NoopHooks.on_reorg(5, 2, &[mk_hash(11)]).unwrap(),
        NoopHooks.on_stale_reset(&tip).unwrap(),
    );
}
#[tokio::test]
async fn advancer_ordering_errors_reorgs_and_panic() {
    let seq =
        vec![Ok(mk_blk(11, mk_hash(10))), Ok(mk_blk(12, mk_hash(11))), Ok(mk_blk(13, mk_hash(12)))];
    for items in [seq.clone(), vec![seq[2].clone(), seq[1].clone(), seq[0].clone()]] {
        let (r, s) = run_adv(mk_tip(10), HashMap::default(), items, &BisectResolver).await;
        assert!(
            matches!(r.unwrap(), PipelineOutcome::Shutdown) &&
                s.get_canonical_tip().unwrap().unwrap().block_number == 13
        );
    }
    let mut bad = mk_blk(11, mk_hash(10));
    bad.fail_continuity = true;
    assert!(
        matches!(run_adv(mk_tip(10), HashMap::default(), vec![Ok(bad)], &BisectResolver).await.0.unwrap(), PipelineOutcome::Fatal(m) if m.contains("state root mismatch"))
    );
    assert!(
        matches!(run_adv(mk_tip(10), HashMap::default(), vec![Err(("boom".into(), ErrorAction::Halt))], &BisectResolver).await.0.unwrap(), PipelineOutcome::Fatal(m) if m.contains("boom"))
    );
    assert!(
        matches!(run_adv(mk_tip(10), HashMap::default(), vec![Err(("timeout".into(), ErrorAction::Retry))], &BisectResolver).await.0.unwrap(), PipelineOutcome::Retry(m) if m.contains("timeout"))
    );
    let (_tx, rx) = kanal::bounded::<WorkerResult<MockBlock>>(4);
    let shut = CancellationToken::new();
    shut.cancel();
    let empty = FlexFetcher::hashes(HashMap::default());
    assert!(matches!(
        chain_advancer(
            &empty,
            Arc::new(MockStore::new(mk_tip(10))),
            Arc::new(NoopHooks),
            &BisectResolver,
            rx,
            mk_tip(10),
            shut
        )
        .await
        .unwrap(),
        PipelineOutcome::Shutdown
    ));
    let rpc = HashMap::from_iter([(10, mk_hash(10))]);
    let bad11 = mk_blk(11, BlockHash::from([0xFF; 32]));
    assert!(
        matches!(run_adv(mk_tip(10), rpc.clone(), vec![Ok(bad11.clone())], &BisectResolver).await.0.unwrap(), PipelineOutcome::Reorg(ev) if ev.rollback_to == 10)
    );
    assert!(
        matches!(run_adv(mk_tip(10), rpc, vec![Ok(mk_blk(12, BlockHash::from([0xFF; 32]))), Ok(mk_blk(11, mk_hash(10)))], &BisectResolver).await.0.unwrap(), PipelineOutcome::Reorg(ev) if ev.rollback_to == 10 && ev.depth == 0 && ev.reverted_hashes.is_empty())
    );
    assert!(
        matches!(run_adv(mk_tip(10), HashMap::default(), vec![Ok(bad11.clone())], &FloorResolver(7)).await.0.unwrap(), PipelineOutcome::Reorg(ev) if ev.rollback_to == 7)
    );
    assert!(
        matches!(run_adv(mk_tip(10), HashMap::default(), vec![Ok(bad11.clone())], &BisectResolver).await.0.unwrap(), PipelineOutcome::Retry(m) if !m.is_empty())
    );
    assert!(
        matches!(run_adv(mk_tip(10), HashMap::from_iter([(10, mk_hash(99))]), vec![Ok(bad11)], &BisectResolver).await.0.unwrap(), PipelineOutcome::Fatal(m) if m.contains("Catastrophic reorg"))
    );
    struct PanicHooks;
    impl PipelineHooks for PanicHooks {
        type Output = MockBlock;
        fn pre_advance(&self, _: &[MockBlock]) -> Result<()> {
            panic!("pre_advance exploded");
        }
    }
    let (tip, (tx, rx)) = (mk_tip(10), kanal::bounded::<WorkerResult<MockBlock>>(4));
    tx.send(Ok(mk_blk(11, tip.block_hash))).unwrap();
    drop(tx);
    let jerr = tokio::spawn(async move {
        chain_advancer(
            &FlexFetcher::hashes(HashMap::default()),
            Arc::new(MockStore::new(tip.clone())),
            Arc::new(PanicHooks),
            &BisectResolver,
            rx,
            tip,
            CancellationToken::new(),
        )
        .await
    })
    .await
    .unwrap_err();
    assert_eq!(*jerr.into_panic().downcast::<&str>().unwrap(), "pre_advance exploded");
    let store = Arc::new(MockStore::new(mk_tip(25)));
    store.advance_chain(&(26..=30).map(mk_tip).collect::<Vec<_>>()).unwrap();
    let (tx, rx) = kanal::bounded(1);
    tx.send(Ok(mk_blk(31, BlockHash::from([0xFF; 32])))).unwrap();
    let PipelineOutcome::Reorg(ev) = chain_advancer(
        &empty,
        store.clone(),
        Arc::new(NoopHooks),
        &FloorResolver(0),
        rx,
        mk_tip(30),
        CancellationToken::new(),
    )
    .await
    .unwrap() else {
        panic!("expected Reorg")
    };
    assert_eq!((ev.rollback_to, ev.depth, store.hash_reads.load(Ordering::SeqCst)), (0, 30, 7));
    assert_eq!(ev.reverted_hashes, (25..=30).map(mk_hash).collect::<Vec<_>>());
}
#[tokio::test]
async fn divergence_workers_pipeline_and_fetcher_bounds() {
    struct MapLookups(HashMap<u64, BlockHash>, u64);
    impl DivergenceLookups for MapLookups {
        fn get_hash(&self, n: BlockNumber) -> StoreResult<Option<BlockHash>> {
            Ok(self.0.get(&n).copied())
        }
        fn get_earliest(&self) -> StoreResult<Option<(BlockNumber, BlockHash)>> {
            Ok(self.0.get(&self.1).map(|&h| (self.1, h)))
        }
    }
    for (div, tip, exp) in [(9u64, 10u64, Some(9)), (5, 10, Some(5)), (0, 5, None)] {
        let (mut loc, mut rem) = (HashMap::default(), HashMap::default());
        for n in 1..=tip {
            loc.insert(n, mk_hash(n));
            rem.insert(
                n,
                if n <= div { mk_hash(n) } else { BlockHash::from([(n + 128) as u8; 32]) },
            );
        }
        let res = find_divergence_point(&FlexFetcher::hashes(rem), &MapLookups(loc, 1), tip).await;
        match exp {
            Some(e) => assert_eq!(res.unwrap(), e),
            None => assert!(matches!(res, Err(DivergenceError::CatastrophicReorg { .. }))),
        }
    }
    struct Proc(bool);
    impl BlockProcessor for Proc {
        type Input = MockBlock;
        type Output = MockBlock;
        type Error = TestError;
        async fn process(&self, b: MockBlock) -> std::result::Result<MockBlock, TestError> {
            if self.0 { Err(TestError("boom".into())) } else { Ok(b) }
        }
    }
    assert_eq!(Proc(false).error_action(&TestError("x".into())), ErrorAction::Halt);
    Proc(false).on_task_done(0, true);
    let ((ftx, frx), (rtx, rrx)) = (kanal::bounded::<MockBlock>(8), kanal::bounded(8));
    let hs = spawn_workers(Arc::new(Proc(false)), frx, rtx, 2);
    for i in 1..=5 {
        ftx.send(mk_blk(i, mk_hash(i - 1))).unwrap();
    }
    drop(ftx);
    let (mut got, rrx) = (Vec::new(), rrx.to_async());
    while let Ok(r) = rrx.recv().await {
        got.push(r.unwrap().number);
    }
    got.sort();
    assert_eq!(got, vec![1, 2, 3, 4, 5]);
    for h in hs {
        h.await.unwrap();
    }
    let ((ftx, frx), (rtx, rrx)) = (kanal::bounded::<MockBlock>(4), kanal::bounded(4));
    let _hs = spawn_workers(Arc::new(Proc(true)), frx, rtx, 1);
    ftx.send(mk_blk(1, mk_hash(0))).unwrap();
    drop(ftx);
    let (err, act) = rrx.to_async().recv().await.unwrap().unwrap_err();
    assert_eq!((err.to_string(), act), ("boom".into(), ErrorAction::Halt));
    let f = Arc::new(FlexFetcher::seq(13, None, None));
    assert_eq!(
        (
            f.latest_block_number().await.unwrap(),
            f.block_hash(7).await.unwrap(),
            f.latest_block_meta().await.unwrap().block_number
        ),
        (13, mk_hash(7), 13)
    );
    let store = Arc::new(MockStore::new(mk_tip(10)));
    let cfg = Arc::new(PipelineConfig {
        concurrent_workers: 1,
        sync_target: Some(13),
        poll_interval: Duration::from_millis(10),
        ..Default::default()
    });
    run_pipeline(
        f.clone(),
        store.clone(),
        Arc::new(Proc(false)),
        Arc::new(NoopHooks),
        cfg,
        CancellationToken::new(),
        BisectResolver,
    )
    .await
    .unwrap();
    assert_eq!(store.get_canonical_tip().unwrap().unwrap().block_number, 13);
    let shut = CancellationToken::new();
    shut.cancel();
    run_pipeline(
        f,
        store,
        Arc::new(Proc(false)),
        Arc::new(NoopHooks),
        Arc::new(PipelineConfig::default()),
        shut,
        BisectResolver,
    )
    .await
    .unwrap();
    let (gtx, grx) = oneshot::channel();
    let (tx, rx) = kanal::bounded::<MockBlock>(8);
    let cfg = Arc::new(PipelineConfig {
        concurrent_workers: 2,
        sync_target: Some(103),
        poll_interval: Duration::from_millis(10),
        ..Default::default()
    });
    let h = tokio::spawn(block_fetcher(
        Arc::new(FlexFetcher::seq(103, None, Some((102, grx)))),
        tx,
        100,
        cfg,
        CancellationToken::new(),
    ));
    let rxa = rx.to_async();
    let mut first3 = [
        rxa.recv().await.unwrap().number,
        rxa.recv().await.unwrap().number,
        rxa.recv().await.unwrap().number,
    ];
    first3.sort();
    assert_eq!(first3, [100, 101, 103]);
    gtx.send(()).unwrap();
    assert_eq!(rxa.recv().await.unwrap().number, 102);
    h.await.unwrap().unwrap();
    for (latest, stuck, tip_buffer, exp_eq, exp_lt) in
        [(110u64, None, 3u64, Some(107u64), None), (10_100, Some(105), 0, None, Some(121))]
    {
        let ff = Arc::new(FlexFetcher::seq(latest, stuck, None));
        let highest = ff.highest.clone();
        let ((tx, rx), shut) = (kanal::bounded::<MockBlock>(1024), CancellationToken::new());
        let drain = tokio::spawn(async move {
            let rx = rx.to_async();
            while rx.recv().await.is_ok() {}
        });
        let cfg = Arc::new(PipelineConfig {
            concurrent_workers: 2,
            poll_interval: Duration::from_millis(10),
            tip_buffer,
            ..Default::default()
        });
        let fh = tokio::spawn(block_fetcher(ff, tx, 100, cfg, shut.clone()));
        let mut prev = 0;
        for _ in 0..40 {
            tokio::time::sleep(Duration::from_millis(50)).await;
            let cur = highest.load(Ordering::Relaxed);
            if cur == prev && cur >= stuck.unwrap_or(107) {
                break;
            }
            prev = cur;
        }
        shut.cancel();
        let _ = tokio::time::timeout(Duration::from_secs(5), fh).await;
        drain.abort();
        let h = highest.load(Ordering::Relaxed);
        if let Some(e) = exp_eq {
            assert_eq!(h, e);
        }
        if let Some(lt) = exp_lt {
            assert!(h < lt, "h={h} lt={lt}");
        }
    }
}
