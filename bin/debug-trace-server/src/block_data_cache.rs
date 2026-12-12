//! Bounded in-memory cache of resolved [`BlockData`], keyed by block hash.
use std::sync::{
    Arc,
    atomic::{AtomicU64, Ordering},
};

use alloy_consensus::Transaction;
use alloy_primitives::{B256, map::HashMap};
use alloy_rpc_types_eth::{Block, BlockTransactions};
use op_alloy_rpc_types::Transaction as OpTransaction;
use quick_cache::{
    OptionsBuilder, Weighter,
    sync::{Cache, DefaultLifecycle},
};
use revm::state::Bytecode;
use rustc_hash::FxBuildHasher;
use stateless_common::witness_size::light_witness_executor_memory_bytes;
use stateless_core::{LightWitness, LightWitnessExecutor};
use stateless_db::bytecode_weight;
use tracing::debug;

use crate::metrics::{CACHE_TYPE_BLOCK_DATA, CacheMetrics, CacheStats};
pub struct BlockData {
    pub block: Block<OpTransaction>,
    pub witness: LightWitnessExecutor,
    pub contracts: HashMap<B256, Bytecode>,
}
impl BlockData {
    pub fn new(
        block: Block<OpTransaction>,
        witness: LightWitness,
        contracts: HashMap<B256, Bytecode>,
    ) -> Self {
        Self { block, witness: witness.into(), contracts }
    }
}
pub const DEFAULT_BLOCK_DATA_CACHE_MAX_BYTES: u64 = 1024 * 1024 * 1024;
pub(crate) const BLOCK_DATA_CACHE_SHARDS: usize = 4;
const EXPECTED_BLOCK_DATA_BYTES: u64 = 256 * 1024;
const ENTRY_OVERHEAD: u64 = 128;
const BLOCK_FIXED_OVERHEAD: u64 = 2048;
const TX_OVERHEAD: u64 = 512;
const ACCESS_LIST_ITEM_BYTES: u64 = 64;
const STORAGE_KEY_BYTES: u64 = 32;
const AUTHORIZATION_BYTES: u64 = 192;
pub fn block_data_weight(data: &BlockData) -> u64 {
    let w = light_witness_executor_memory_bytes(&data.witness) as u64;
    let c: u64 = data.contracts.values().map(bytecode_weight).sum();
    let b = BLOCK_FIXED_OVERHEAD +
        match &data.block.transactions {
            BlockTransactions::Full(txs) => txs
                .iter()
                .map(|tx| {
                    let al = tx.inner.access_list().map_or(0, |al| {
                        al.iter()
                            .map(|i| {
                                ACCESS_LIST_ITEM_BYTES +
                                    i.storage_keys.len() as u64 * STORAGE_KEY_BYTES
                            })
                            .sum()
                    });
                    let au = tx
                        .inner
                        .authorization_list()
                        .map_or(0, |a| a.len() as u64 * AUTHORIZATION_BYTES);
                    TX_OVERHEAD + tx.inner.input().len() as u64 + al + au
                })
                .sum::<u64>(),
            other => other.len() as u64 * TX_OVERHEAD,
        };
    ENTRY_OVERHEAD + w + c + b
}
#[derive(Debug, Clone, Default)]
pub struct BlockDataWeighter;
impl Weighter<B256, (u64, Arc<BlockData>)> for BlockDataWeighter {
    fn weight(&self, _: &B256, val: &(u64, Arc<BlockData>)) -> u64 {
        val.0
    }
}
type MemoryCache = Cache<B256, (u64, Arc<BlockData>), BlockDataWeighter, FxBuildHasher>;
pub struct BlockDataCache {
    cache: MemoryCache,
    hits: AtomicU64,
    misses: AtomicU64,
    admission_rejects: AtomicU64,
    metrics: CacheMetrics,
}
impl BlockDataCache {
    pub fn new(max_bytes: u64) -> Self {
        Self::with_shards(max_bytes, BLOCK_DATA_CACHE_SHARDS)
    }
    fn with_shards(max_bytes: u64, shards: usize) -> Self {
        let est = (max_bytes / EXPECTED_BLOCK_DATA_BYTES).clamp(64, 4096) as usize;
        let opts = OptionsBuilder::new()
            .estimated_items_capacity(est)
            .weight_capacity(max_bytes)
            .shards(shards)
            .build()
            .expect("valid");
        Self {
            cache: Cache::with_options(
                opts,
                BlockDataWeighter,
                FxBuildHasher,
                DefaultLifecycle::default(),
            ),
            hits: AtomicU64::new(0),
            misses: AtomicU64::new(0),
            admission_rejects: AtomicU64::new(0),
            metrics: CacheMetrics::new_for_cache(CACHE_TYPE_BLOCK_DATA),
        }
    }
    pub fn get(&self, hash: &B256) -> Option<Arc<BlockData>> {
        let res = self.cache.get(hash).map(|(_, d)| d);
        if res.is_some() {
            self.hits.fetch_add(1, Ordering::Relaxed);
            self.metrics.record_hit();
        } else {
            self.misses.fetch_add(1, Ordering::Relaxed);
            self.metrics.record_miss();
        }
        res
    }
    pub fn insert(&self, hash: B256, data: Arc<BlockData>) {
        let weight = block_data_weight(&data);
        self.cache.insert(hash, (weight, data));
        if self.cache.peek(&hash).is_none() {
            self.admission_rejects.fetch_add(1, Ordering::Relaxed);
            self.metrics.record_admission_reject();
            debug!(block_hash = %hash, weight, "Block-data cache did not retain insert");
        }
        self.refresh_size_gauges();
    }
    pub fn remove(&self, hash: &B256) -> bool {
        let removed = self.cache.remove(hash).is_some();
        self.refresh_size_gauges();
        removed
    }
    pub fn stats(&self) -> CacheStats {
        let (n, b) = self.refresh_size_gauges();
        CacheStats {
            entry_count: n as u64,
            total_bytes: b,
            hits: self.hits.load(Ordering::Relaxed),
            misses: self.misses.load(Ordering::Relaxed),
        }
    }
    fn refresh_size_gauges(&self) -> (usize, u64) {
        let (n, b) = (self.cache.len(), self.cache.weight());
        self.metrics.set_size(n, b as usize);
        (n, b)
    }
}

#[cfg(test)]
pub(crate) mod test_support {
    use stateless_test_utils::fixtures::TestFixtures;

    use super::*;
    pub(crate) fn fixture_parts() -> (Block<OpTransaction>, LightWitness, HashMap<B256, Bytecode>) {
        let fx = TestFixtures::synthetic_shared();
        let (_, hash) = fx.paired_blocks()[0];
        (
            fx.blocks[&hash].clone(),
            LightWitness::from(&fx.salt_witnesses[&hash]),
            fx.contracts.iter().map(|(h, c)| (*h, c.clone())).collect(),
        )
    }
    pub(crate) fn fixture_block_data() -> BlockData {
        let (b, w, c) = fixture_parts();
        BlockData::new(b, w, c)
    }
}

#[cfg(test)]
mod tests {
    use alloy_consensus::{Signed, TxEip7702, transaction::Recovered};
    use alloy_primitives::{Address, Bytes, Signature, U256};
    use mega_evm::{
        alloy_eips::{
            eip2930::{AccessList, AccessListItem},
            eip7702::{Authorization, SignedAuthorization},
        },
        op_alloy_consensus::OpTxEnvelope,
    };

    use super::{test_support::fixture_block_data, *};
    #[test]
    fn weigher_hit_miss_eviction_and_oversized_rejection() {
        let mut data = fixture_block_data();
        let base = block_data_weight(&data);
        let auth = SignedAuthorization::new_unchecked(
            Authorization { chain_id: U256::ONE, address: Address::ZERO, nonce: 0 },
            0,
            U256::ONE,
            U256::ONE,
        );
        let tx = TxEip7702 {
            chain_id: 1,
            nonce: 0,
            gas_limit: 21_000,
            max_fee_per_gas: 0,
            max_priority_fee_per_gas: 0,
            to: Address::ZERO,
            value: U256::ZERO,
            access_list: AccessList(vec![AccessListItem {
                address: Address::ZERO,
                storage_keys: vec![B256::ZERO; 3],
            }]),
            authorization_list: vec![auth.clone(), auth],
            input: Bytes::from(vec![0u8; 100]),
        };
        let BlockTransactions::Full(txs) = &mut data.block.transactions else { panic!() };
        txs.push(op_alloy_rpc_types::Transaction {
            inner: alloy_rpc_types_eth::Transaction {
                inner: Recovered::new_unchecked(
                    OpTxEnvelope::Eip7702(Signed::new_unchecked(
                        tx,
                        Signature::test_signature(),
                        B256::ZERO,
                    )),
                    Address::ZERO,
                ),
                block_hash: None,
                block_number: None,
                block_timestamp: None,
                transaction_index: None,
                effective_gas_price: None,
            },
            deposit_nonce: None,
            deposit_receipt_version: None,
        });
        assert_eq!(
            block_data_weight(&data) - base,
            TX_OVERHEAD +
                100 +
                ACCESS_LIST_ITEM_BYTES +
                3 * STORAGE_KEY_BYTES +
                2 * AUTHORIZATION_BYTES
        );
        let shared = Arc::new(fixture_block_data());
        let (one, cache, hash) = (
            block_data_weight(&shared),
            BlockDataCache::new(DEFAULT_BLOCK_DATA_CACHE_MAX_BYTES),
            B256::from([1u8; 32]),
        );
        assert!(cache.get(&hash).is_none());
        cache.insert(hash, Arc::clone(&shared));
        assert!(Arc::ptr_eq(&cache.get(&hash).unwrap(), &shared));
        assert_eq!(
            (cache.stats().hits, cache.stats().misses, cache.stats().entry_count),
            (1, 1, 1)
        );
        assert!(cache.remove(&hash) && cache.get(&hash).is_none());
        let bounded = BlockDataCache::with_shards(one * 5 / 2, 1);
        for i in 1..=3u8 {
            bounded.insert(B256::from([i; 32]), Arc::clone(&shared));
        }
        assert_eq!((bounded.stats().entry_count, bounded.stats().total_bytes), (2, one * 2));
        let tiny = BlockDataCache::with_shards(one / 2, 1);
        tiny.insert(hash, shared);
        assert!(tiny.get(&hash).is_none() && tiny.admission_rejects.load(Ordering::Relaxed) == 1);
    }
}
