//! Trace server pipeline components ([`TraceFetcher`], [`TraceProcessor`], [`TraceHooks`]).
use std::{
    sync::{Arc, Mutex},
    time::{Duration, Instant},
};

use alloy_primitives::{BlockHash, BlockNumber};
use alloy_rpc_types_eth::{Block, BlockId, BlockNumberOrTag};
use eyre::Result;
use op_alloy_rpc_types::Transaction;
use stateless_common::RpcClient;
use stateless_core::{
    LightWitness,
    db::BlockMeta,
    pipeline::{BlockFetcher, BlockProcessor, PipelineHooks},
};

use crate::{
    data_provider::CanonicalHashMemo, response_cache::ResponseCache, server_db::BlockStore,
};
const FRONTIER_FRESHNESS_BLOCKS: u64 = 256;
const GENERATOR_WITNESS_GRACE: Duration = Duration::from_secs(6);
pub struct TraceFetcher {
    rpc_client: Arc<RpcClient>,
    frontier_routing: bool,
    remote_head: Mutex<Option<(u64, Instant)>>,
    generator_grace: Duration,
}
impl TraceFetcher {
    pub fn new(rpc_client: Arc<RpcClient>, frontier_routing: bool) -> Self {
        Self {
            rpc_client,
            frontier_routing,
            remote_head: Mutex::new(None),
            generator_grace: GENERATOR_WITNESS_GRACE,
        }
    }
    fn note_remote_head(&self, head: u64) {
        *self.remote_head.lock().unwrap() = Some((head, Instant::now()));
    }
    async fn fetch_witness(&self, number: u64, hash: BlockHash) -> LightWitness {
        let fresh = self.remote_head.lock().unwrap().is_some_and(|(h, at)| {
            h.saturating_sub(number) <= FRONTIER_FRESHNESS_BLOCKS &&
                at.elapsed() <= self.generator_grace
        });
        if fresh &&
            self.frontier_routing &&
            let Ok((light, _)) = tokio::time::timeout(
                self.generator_grace,
                self.rpc_client.get_witness_light_first_provider_only(number, hash),
            )
            .await
        {
            return light;
        }
        self.rpc_client.get_witness_light(number, hash).await.0
    }
}
impl BlockFetcher for TraceFetcher {
    type Output = (Block<Transaction>, LightWitness);
    async fn fetch(&self, n: u64) -> Result<Self::Output> {
        let h = self.rpc_client.get_block_hash(n).await;
        let (w, b) = tokio::join!(
            self.fetch_witness(n, h),
            self.rpc_client.get_block(BlockId::Number(n.into()), true)
        );
        Ok((b, w))
    }
    async fn latest_block_number(&self) -> Result<u64> {
        let h = self.rpc_client.get_latest_block_number().await;
        self.note_remote_head(h);
        Ok(h)
    }
    async fn block_hash(&self, n: u64) -> Result<BlockHash> {
        Ok(self.rpc_client.get_block_hash(n).await)
    }
    async fn latest_block_meta(&self) -> Result<BlockMeta> {
        Ok(BlockMeta::from_header(
            &self.rpc_client.get_header(BlockId::Number(BlockNumberOrTag::Latest), false).await,
        ))
    }
}
pub struct TraceProcessedBlock {
    pub block: Block<Transaction>,
    pub witness: LightWitness,
    pub meta: BlockMeta,
}
impl stateless_core::ProcessedBlock for TraceProcessedBlock {
    fn block_number(&self) -> BlockNumber {
        self.meta.block_number
    }
    fn block_hash(&self) -> BlockHash {
        self.meta.block_hash
    }
    fn parent_hash(&self) -> BlockHash {
        self.block.header.parent_hash
    }
    fn to_block_meta(&self) -> BlockMeta {
        self.meta.clone()
    }
}
pub struct TraceProcessor;
impl BlockProcessor for TraceProcessor {
    type Input = (Block<Transaction>, LightWitness);
    type Output = TraceProcessedBlock;
    type Error = std::convert::Infallible;
    async fn process(
        &self,
        (block, witness): Self::Input,
    ) -> std::result::Result<TraceProcessedBlock, Self::Error> {
        let meta = BlockMeta::from_header(&block.header);
        Ok(TraceProcessedBlock { block, witness, meta })
    }
}
pub struct TraceHooks {
    pub db: Arc<dyn BlockStore>,
    pub response_cache: Option<ResponseCache>,
    pub canonical_hash_memo: CanonicalHashMemo,
}
impl TraceHooks {
    pub fn new(
        db: Arc<dyn BlockStore>,
        response_cache: Option<ResponseCache>,
        canonical_hash_memo: CanonicalHashMemo,
    ) -> Self {
        Self { db, response_cache, canonical_hash_memo }
    }
}
impl PipelineHooks for TraceHooks {
    type Output = TraceProcessedBlock;
    fn pre_advance(&self, items: &[TraceProcessedBlock]) -> eyre::Result<()> {
        let pairs: Vec<_> = items.iter().map(|i| (&i.block, &i.witness)).collect();
        Ok(self.db.store_block_data(&pairs)?)
    }
    fn post_advance(&self, tip: &BlockMeta) -> eyre::Result<()> {
        ::metrics::gauge!("debug_trace.local_chain_height", "scope" => "chain_sync")
            .set(tip.block_number as f64);
        Ok(())
    }
    fn on_reorg(&self, _: BlockNumber, depth: u64, reverted: &[BlockHash]) -> eyre::Result<()> {
        if !reverted.is_empty() {
            ::metrics::histogram!("debug_trace.reorg_depth", "scope" => "chain_sync")
                .record(reverted.len() as f64);
            if let Some(c) = &self.response_cache {
                tracing::info!(
                    count = reverted.len(),
                    "Invalidating response cache for reorged blocks"
                );
                c.invalidate_blocks(reverted);
            }
        }
        self.canonical_hash_memo.on_reorg(depth);
        Ok(())
    }
    fn on_stale_reset(&self, _: &BlockMeta) -> eyre::Result<()> {
        if let Some(c) = &self.response_cache {
            c.invalidate_all();
        }
        self.canonical_hash_memo.clear();
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use std::sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    };

    use alloy_primitives::B256;
    use stateless_common::{BackoffPolicy, RpcClientConfig, RpcMetrics};

    use super::*;
    use crate::{
        data_provider::test_support::{fixture_wire, scripted_witness_rpc, start_mock_rpc},
        raw_json::RawJson,
        response_cache::{CachedResource, ResponseVariant},
        server_db::test_support::{StubBlockStore, make_block_meta},
    };
    fn test_fetcher(
        urls: &[&str],
        routing: bool,
        grace: Duration,
        metrics: Option<Arc<dyn RpcMetrics>>,
    ) -> TraceFetcher {
        let cfg = RpcClientConfig {
            rpc_retry: BackoffPolicy::new(Duration::from_millis(1), Duration::from_millis(2)),
            per_attempt_timeout: Duration::from_millis(500),
            metrics,
            ..RpcClientConfig::trace_server()
        };
        let mut f = TraceFetcher::new(
            Arc::new(
                RpcClient::new_with_config(&["http://127.0.0.1:9/"], urls, cfg, None).unwrap(),
            ),
            routing,
        );
        f.generator_grace = grace;
        f
    }
    #[tokio::test]
    async fn frontier_routing_grace_and_failover() {
        let (number, hash, wire, light) = fixture_wire();
        let (_g, gu, gh) = scripted_witness_rpc(2, Some(wire.clone())).await;
        let (_f, fu, fh) = scripted_witness_rpc(0, None).await;
        let f = test_fetcher(&[&gu, &fu], true, Duration::from_secs(10), None);
        f.note_remote_head(number);
        assert_eq!(f.fetch_witness(number, hash).await, light);
        assert_eq!((gh.load(Ordering::Relaxed), fh.load(Ordering::Relaxed)), (3, 0));
        for (routing, age) in [
            (true, Some((number + FRONTIER_FRESHNESS_BLOCKS + 1, Duration::ZERO))),
            (false, Some((number, Duration::ZERO))),
            (true, None),
            (true, Some((number, Duration::from_secs(2)))),
        ] {
            let (_g, gu, gh) = scripted_witness_rpc(0, None).await;
            let (_f, fu, fh) = scripted_witness_rpc(0, Some(wire.clone())).await;
            let f = test_fetcher(&[&gu, &fu], routing, Duration::from_millis(500), None);
            if let Some((h, a)) = age {
                *f.remote_head.lock().unwrap() = Some((h, Instant::now() - a));
            }
            assert_eq!(f.fetch_witness(number, hash).await, light);
            assert_eq!((gh.load(Ordering::Relaxed), fh.load(Ordering::Relaxed)), (1, 1));
        }
        let (_h, url, _) = start_mock_rpc(0x64).await;
        let rpc = Arc::new(
            RpcClient::new_with_config(&[&url], &[&url], RpcClientConfig::trace_server(), None)
                .unwrap(),
        );
        let f = TraceFetcher::new(rpc, true);
        assert_eq!(f.latest_block_number().await.unwrap(), 0x64);
        assert_eq!(f.remote_head.lock().unwrap().map(|(h, _)| h), Some(0x64));
    }
    struct DlCounter(AtomicUsize);
    impl stateless_common::RpcMetrics for DlCounter {
        fn on_rpc_attempt(
            &self,
            _: stateless_common::RpcMethod,
            _: &str,
            _: stateless_common::metrics::RpcAttemptOutcome,
            _: f64,
        ) {
        }
        fn on_witness_fetch(&self, _: stateless_common::WitnessSizeBreakdown) {}
        fn on_rpc_deadline_exceeded(&self, _: stateless_common::RpcMethod, _: f64) {
            self.0.fetch_add(1, Ordering::Relaxed);
        }
    }
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn downed_generator_falls_back_after_grace_without_deadline_metric() {
        let (number, hash, wire, light) = fixture_wire();
        let dead = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let gu = format!("http://{}", dead.local_addr().unwrap());
        drop(dead);
        let (_fb, fu, fh) = scripted_witness_rpc(0, Some(wire)).await;
        let dl = Arc::new(DlCounter(AtomicUsize::new(0)));
        let f =
            test_fetcher(&[&gu, &fu], true, Duration::from_millis(200), Some(Arc::clone(&dl) as _));
        f.note_remote_head(number);
        let t0 = Instant::now();
        assert_eq!(f.fetch_witness(number, hash).await, light);
        assert!(
            t0.elapsed() >= Duration::from_millis(200) &&
                fh.load(Ordering::Relaxed) >= 1 &&
                dl.0.load(Ordering::Relaxed) == 0
        );
    }
    #[test]
    fn hooks_invalidate_cache_and_memo_on_reorg_and_stale_reset() {
        let cache = ResponseCache::new(1_000_000, 100);
        let (h1, h2, resp) = (
            B256::from([1u8; 32]),
            B256::from([2u8; 32]),
            RawJson::try_new(&serde_json::json!({"v": 1})).unwrap(),
        );
        cache.insert(CachedResource::DebugTraceBlock, h1, ResponseVariant::Default, &resp);
        cache.insert(CachedResource::TraceBlock, h1, ResponseVariant::Default, &resp);
        cache.insert(CachedResource::DebugTraceBlock, h2, ResponseVariant::Default, &resp);
        let memo = CanonicalHashMemo::new(16);
        memo.insert(42, h1);
        let hooks =
            TraceHooks::new(Arc::new(StubBlockStore::default()), Some(cache.clone()), memo.clone());
        hooks.on_reorg(10, 1, &[h1]).unwrap();
        assert!(
            cache.get(CachedResource::DebugTraceBlock, h1, ResponseVariant::Default).is_none() &&
                cache.get(CachedResource::TraceBlock, h1, ResponseVariant::Default).is_none() &&
                cache
                    .get(CachedResource::DebugTraceBlock, h2, ResponseVariant::Default)
                    .is_some() &&
                memo.get(&42).is_some()
        );
        hooks.on_reorg(10, 1_000, &[Default::default()]).unwrap();
        assert!(memo.get(&42).is_none());
        memo.insert(42, h1);
        hooks.on_stale_reset(&make_block_meta(100)).unwrap();
        assert!(
            memo.get(&42).is_none() &&
                cache
                    .get(CachedResource::DebugTraceBlock, h2, ResponseVariant::Default)
                    .is_none()
        );
    }
}
