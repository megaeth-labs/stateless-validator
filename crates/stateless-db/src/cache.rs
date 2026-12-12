//! In-memory write-through cache for contract bytecodes backed by [`ContractStore`].
use std::sync::{
    Arc,
    atomic::{AtomicU64, Ordering},
};

use alloy_primitives::{B256, map::HashMap};
use quick_cache::{
    Weighter,
    sync::{Cache, DefaultLifecycle},
};
use revm::state::Bytecode;
use rustc_hash::FxBuildHasher;
use stateless_core::db::{ContractLookup, ContractStore, StoreResult};
pub const DEFAULT_CONTRACT_CACHE_MAX_BYTES: u64 = 512 * 1024 * 1024;
pub const DEFAULT_CONTRACT_CACHE_ESTIMATED_ITEMS: usize = 8192;
#[derive(Debug, Clone, Copy)]
pub struct ContractCacheConfig {
    pub max_bytes: u64,
    pub estimated_items: usize,
}
impl Default for ContractCacheConfig {
    fn default() -> Self {
        Self {
            max_bytes: DEFAULT_CONTRACT_CACHE_MAX_BYTES,
            estimated_items: DEFAULT_CONTRACT_CACHE_ESTIMATED_ITEMS,
        }
    }
}
pub fn bytecode_weight(code: &Bytecode) -> u64 {
    128 + code.bytes_slice().len() as u64
}
#[derive(Debug, Clone, Default)]
pub(crate) struct BytecodeWeighter;
impl Weighter<B256, Bytecode> for BytecodeWeighter {
    fn weight(&self, _: &B256, val: &Bytecode) -> u64 {
        bytecode_weight(val)
    }
}
type MemoryCache =
    Cache<B256, Bytecode, BytecodeWeighter, FxBuildHasher, DefaultLifecycle<B256, Bytecode>>;
#[derive(Debug, Clone, Copy, Default)]
pub struct ContractCacheStats {
    pub hits: u64,
    pub misses: u64,
    pub inserts: u64,
    pub len: usize,
    pub weight: u64,
}
pub struct ContractCache {
    memory: MemoryCache,
    store: Arc<dyn ContractStore>,
    hits: AtomicU64,
    misses: AtomicU64,
    inserts: AtomicU64,
}
impl ContractCache {
    pub fn new(store: Arc<dyn ContractStore>) -> Self {
        Self::with_config(store, ContractCacheConfig::default())
    }
    pub fn with_config(store: Arc<dyn ContractStore>, cfg: ContractCacheConfig) -> Self {
        Self {
            memory: Cache::with(
                cfg.estimated_items,
                cfg.max_bytes,
                BytecodeWeighter,
                FxBuildHasher,
                DefaultLifecycle::default(),
            ),
            store,
            hits: AtomicU64::new(0),
            misses: AtomicU64::new(0),
            inserts: AtomicU64::new(0),
        }
    }
    pub fn get(&self, hashes: &[B256]) -> StoreResult<ContractLookup> {
        let (mut found, mut uncached, mut hits, mut misses) =
            (HashMap::default(), Vec::new(), 0u64, 0u64);
        found.reserve(hashes.len());
        for &h in hashes {
            if let Some(code) = self.memory.get(&h) {
                hits += 1;
                found.insert(h, code);
            } else {
                misses += 1;
                uncached.push(h);
            }
        }
        if hits > 0 {
            self.hits.fetch_add(hits, Ordering::Relaxed);
        }
        if misses > 0 {
            self.misses.fetch_add(misses, Ordering::Relaxed);
        }
        if uncached.is_empty() {
            return Ok((found, Vec::new()));
        }
        let (from_disk, missing) = self.store.get_contracts(&uncached)?;
        for (h, code) in &from_disk {
            self.memory.insert(*h, code.clone());
        }
        found.extend(from_disk);
        Ok((found, missing))
    }
    pub fn insert(&self, codes: &[(B256, Bytecode)]) -> StoreResult<()> {
        let uncached: Vec<_> =
            codes.iter().filter(|(h, _)| self.memory.peek(h).is_none()).cloned().collect();
        if uncached.is_empty() {
            return Ok(());
        }
        self.store.add_contracts(&uncached)?;
        for (h, code) in uncached {
            self.memory.insert(h, code);
        }
        self.inserts.fetch_add(1, Ordering::Relaxed);
        Ok(())
    }
    pub fn stats(&self) -> ContractCacheStats {
        ContractCacheStats {
            hits: self.hits.load(Ordering::Relaxed),
            misses: self.misses.load(Ordering::Relaxed),
            inserts: self.inserts.load(Ordering::Relaxed),
            len: self.memory.len(),
            weight: self.memory.weight(),
        }
    }
}

#[cfg(test)]
mod tests {
    use std::sync::{
        Mutex,
        atomic::{AtomicBool, AtomicUsize, Ordering},
    };

    use alloy_primitives::Bytes;
    use stateless_core::db::StoreError;

    use super::*;
    fn bc(len: usize, fill: u8) -> Bytecode {
        Bytecode::new_raw(Bytes::from(vec![fill; len]))
    }
    fn h(n: u8) -> B256 {
        B256::from([n; 32])
    }
    #[derive(Default)]
    struct FakeStore {
        data: Mutex<HashMap<B256, Bytecode>>,
        get_calls: AtomicUsize,
        add_calls: AtomicUsize,
        fail_add: AtomicBool,
    }
    impl ContractStore for FakeStore {
        fn get_contracts(&self, hashes: &[B256]) -> StoreResult<ContractLookup> {
            self.get_calls.fetch_add(1, Ordering::Relaxed);
            let map = self.data.lock().unwrap();
            let (mut found, mut missing) = (HashMap::default(), Vec::new());
            for &h in hashes {
                match map.get(&h) {
                    Some(v) => {
                        found.insert(h, v.clone());
                    }
                    None => missing.push(h),
                }
            }
            Ok((found, missing))
        }
        fn add_contracts(&self, codes: &[(B256, Bytecode)]) -> StoreResult<()> {
            self.add_calls.fetch_add(1, Ordering::Relaxed);
            if self.fail_add.load(Ordering::Relaxed) {
                return Err(StoreError::Corrupt("fake add failure".into()));
            }
            let mut map = self.data.lock().unwrap();
            for (hash, code) in codes {
                map.insert(*hash, code.clone());
            }
            Ok(())
        }
    }
    #[test]
    fn cache_lookup_write_through_errors_stats_and_eviction() {
        let (store, c1) = (Arc::new(FakeStore::default()), bc(1, 0xAA));
        let cache = ContractCache::new(store.clone());
        cache.memory.insert(h(1), c1.clone());
        let (found, missing) = cache.get(&[h(1)]).unwrap();
        assert_eq!(found[&h(1)].bytes_slice().as_ptr(), c1.bytes_slice().as_ptr());
        assert!(missing.is_empty() && store.get_calls.load(Ordering::Relaxed) == 0);
        store.data.lock().unwrap().insert(h(2), bc(1, 0xBB));
        let (found, missing) = cache.get(&[h(2), h(9)]).unwrap();
        assert_eq!(
            (found.len(), missing, store.get_calls.load(Ordering::Relaxed)),
            (1, vec![h(9)], 1)
        );
        let _ = cache.get(&[h(2)]).unwrap();
        assert_eq!(store.get_calls.load(Ordering::Relaxed), 1);
        cache.insert(&[]).unwrap();
        assert_eq!(store.add_calls.load(Ordering::Relaxed), 0);
        cache.insert(&[(h(3), bc(1, 0xCC))]).unwrap();
        cache.insert(&[(h(3), bc(1, 0xCC))]).unwrap();
        assert_eq!(store.add_calls.load(Ordering::Relaxed), 1);
        store.fail_add.store(true, Ordering::Relaxed);
        assert!(matches!(cache.insert(&[(h(4), bc(1, 0xDD))]), Err(StoreError::Corrupt(_))));
        assert!(cache.memory.get(&h(4)).is_none());
        let st = cache.stats();
        assert_eq!((st.hits, st.misses, st.inserts), (2, 2, 1));
        let ev = ContractCache::with_config(
            Arc::new(FakeStore::default()),
            ContractCacheConfig { max_bytes: 3 * 1024, estimated_items: 8 },
        );
        for i in 0..10u8 {
            ev.insert(&[(h(i), bc(1024, i))]).unwrap();
        }
        let s = ev.stats();
        assert!(s.weight <= 3 * 1024 && (1..=2).contains(&s.len));
    }
}
