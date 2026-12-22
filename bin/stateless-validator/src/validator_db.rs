//! Minimal persistent storage backed by redb for the stateless validator.
//!
//! Only stores data that must survive restarts: anchor block, canonical tip,
//! contract bytecodes, and genesis configuration.
//!
//! CANONICAL_CHAIN is bounded to `max_chain_length` entries; older entries are
//! pruned inline during [`ChainStore::advance_chain`].

use std::path::Path;

use alloy_primitives::{B256, BlockHash, BlockNumber, map::HashMap};
use redb::TableDefinition;
use revm::state::Bytecode;
use stateless_core::{
    DivergenceLookups,
    db::{BlockMeta, ChainStore, ContractStore, StoreResult, StoreResultExt},
};
use stateless_db::{DEFAULT_MAX_CHAIN_LENGTH, RedbStore, ValidatedChain};

/// Genesis configuration (write-once). Singleton key "genesis", Value: JSON bytes.
const GENESIS_CONFIG: TableDefinition<&str, Vec<u8>> = TableDefinition::new("genesis_config");

/// Minimal persistent storage backed by redb.
pub struct ValidatorDB {
    store: RedbStore,
}

impl ValidatorDB {
    /// Creates or opens a persistent store at the given path, using [`DEFAULT_MAX_CHAIN_LENGTH`]
    /// as the canonical-chain retention cap. Use [`ValidatorDB::with_max_chain_length`] to
    /// override the cap.
    pub fn new(db_path: impl AsRef<Path>) -> StoreResult<Self> {
        Self::with_max_chain_length(db_path, DEFAULT_MAX_CHAIN_LENGTH)
    }

    /// Creates or opens a persistent store at the given path with an explicit
    /// canonical-chain retention cap.
    pub fn with_max_chain_length(
        db_path: impl AsRef<Path>,
        max_chain_length: u64,
    ) -> StoreResult<Self> {
        let store = RedbStore::open_validated(db_path, max_chain_length)?;

        // Initialize the validator-specific genesis table.
        let write_txn = store.begin_write()?;
        {
            let _ = write_txn.open_table(GENESIS_CONFIG).store_err()?;
        }
        write_txn.commit().store_err()?;

        Ok(Self { store })
    }
}

impl ContractStore for ValidatorDB {
    fn get_contracts(&self, hashes: &[B256]) -> StoreResult<(HashMap<B256, Bytecode>, Vec<B256>)> {
        self.store.get_contracts(hashes)
    }

    fn add_contracts(&self, codes: &[(B256, Bytecode)]) -> StoreResult<()> {
        self.store.add_contracts(codes)
    }
}

impl ValidatorDB {
    /// Persist raw genesis JSON bytes. Inherent (not a trait): genesis storage is specific to the
    /// stateless-validator bin — nothing in stateless-core is generic over it, so it doesn't earn
    /// a shared trait.
    pub fn store_genesis(&self, json_bytes: &[u8]) -> StoreResult<()> {
        let write_txn = self.store.begin_write()?;
        {
            let mut table = write_txn.open_table(GENESIS_CONFIG).store_err()?;
            table.insert("genesis", json_bytes.to_vec()).store_err()?;
        }
        write_txn.commit().store_err()?;
        Ok(())
    }

    /// The validated chain `(anchor, validated]`, both ends from one snapshot: what the reporter
    /// sends upstream and what startup checks the anchor flags against.
    pub fn validated_chain(&self) -> StoreResult<ValidatedChain> {
        self.store.validated_chain()
    }

    /// Load the persisted raw genesis JSON bytes, if any.
    pub fn load_genesis(&self) -> StoreResult<Option<Vec<u8>>> {
        let read_txn = self.store.begin_read()?;
        let table = read_txn.open_table(GENESIS_CONFIG).store_err()?;
        Ok(table.get("genesis").store_err()?.map(|data| data.value()))
    }
}

impl ChainStore for ValidatorDB {
    fn get_canonical_tip(&self) -> StoreResult<Option<BlockMeta>> {
        self.store.get_canonical_tip()
    }

    fn get_anchor(&self) -> StoreResult<Option<BlockMeta>> {
        self.store.get_anchor()
    }

    fn advance_chain(&self, blocks: &[BlockMeta]) -> StoreResult<()> {
        self.store.advance_chain(blocks)
    }

    fn get_block_hash(&self, block_number: BlockNumber) -> StoreResult<Option<BlockHash>> {
        self.store.get_block_hash(block_number)
    }

    /// Rewinds the validated chain to `to_block`, never below the anchor; see [`RedbStore`].
    /// The anchor is a valid target even after its row was pruned, which is how a reorg below
    /// the retained window but above the anchor restarts validation from the anchor
    /// (`ValidatorReorgResolver`).
    fn rollback_chain(&self, to_block: BlockNumber) -> StoreResult<()> {
        self.store.rollback_chain(to_block)
    }

    fn reset_to_anchor(&self, anchor: &BlockMeta) -> StoreResult<()> {
        self.store.reset_to_anchor(anchor)
    }
}

impl DivergenceLookups for ValidatorDB {
    fn get_hash(&self, block_number: BlockNumber) -> StoreResult<Option<BlockHash>> {
        self.store.get_hash(block_number)
    }

    fn get_earliest(&self) -> StoreResult<Option<(BlockNumber, BlockHash)>> {
        self.store.get_earliest()
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use stateless_db::ContractCache;

    use super::*;
    use crate::test_support::{make_block_meta, temp_store};

    #[test]
    fn test_anchor_block_roundtrip() {
        let (_dir, store) = temp_store();

        assert!(ChainStore::get_anchor(&store).unwrap().is_none());

        let tip = BlockMeta {
            block_number: 42,
            block_hash: BlockHash::from([1u8; 32]),
            post_state_root: B256::from([2u8; 32]),
            post_withdrawals_root: B256::from([3u8; 32]),
        };
        store.reset_to_anchor(&tip).unwrap();

        let loaded = ChainStore::get_anchor(&store).unwrap().unwrap();
        assert_eq!(loaded, tip);
    }

    #[test]
    fn test_canonical_tip_roundtrip() {
        let (_dir, store) = temp_store();

        assert!(store.get_canonical_tip().unwrap().is_none());

        let tip = BlockMeta {
            block_number: 100,
            block_hash: BlockHash::from([10u8; 32]),
            post_state_root: B256::from([20u8; 32]),
            post_withdrawals_root: B256::from([30u8; 32]),
        };
        ChainStore::advance_chain(&store, std::slice::from_ref(&tip)).unwrap();

        let loaded = store.get_canonical_tip().unwrap().unwrap();
        assert_eq!(loaded, tip);

        // Update tip
        let tip2 = BlockMeta { block_number: 101, ..tip };
        ChainStore::advance_chain(&store, std::slice::from_ref(&tip2)).unwrap();
        let loaded2 = store.get_canonical_tip().unwrap().unwrap();
        assert_eq!(loaded2.block_number, 101);
    }

    #[test]
    fn test_contracts_roundtrip() {
        let (_dir, store) = temp_store();

        let bytecode1 = Bytecode::new_raw(alloy_primitives::Bytes::from_static(&[0x60, 0x00]));
        let bytecode2 = Bytecode::new_raw(alloy_primitives::Bytes::from_static(&[0x60, 0x01]));

        // The read path re-checks that stored bytecode hashes back to its key, so
        // stored entries must be keyed by their real code hashes.
        let hash1 = bytecode1.hash_slow();
        let hash2 = bytecode2.hash_slow();
        let hash3 = B256::from([3u8; 32]);

        store.add_contracts(&[(hash1, bytecode1.clone()), (hash2, bytecode2.clone())]).unwrap();

        let (found, missing) = store.get_contracts(&[hash1, hash2, hash3]).unwrap();
        assert_eq!(found.len(), 2);
        assert_eq!(missing, vec![hash3]);
        assert_eq!(found[&hash1].bytes_slice(), bytecode1.bytes_slice());
        assert_eq!(found[&hash2].bytes_slice(), bytecode2.bytes_slice());
    }

    #[test]
    fn test_genesis_roundtrip() {
        let (_dir, store) = temp_store();

        assert!(store.load_genesis().unwrap().is_none());

        let genesis_bytes = br#"{"config":{"chainId":4326}}"#;
        store.store_genesis(genesis_bytes).unwrap();

        let loaded = store.load_genesis().unwrap().unwrap();
        assert_eq!(loaded, genesis_bytes);
    }

    /// Legacy data directories persisted `serde_json::to_vec(&alloy_genesis::Genesis)` in
    /// `GENESIS_CONFIG`, which emits `alloy_genesis::ChainConfig` defaults (`daoForkSupport`,
    /// `terminalTotalDifficultyPassed`) and drops `gasUsed`. Verify legacy DB bytes reload through
    /// [`crate::app::load_or_create_chain_config`] identically to the raw genesis JSON file.
    #[test]
    fn test_legacy_alloy_genesis_db_bytes_parse_identically_to_raw() {
        let (_dir, store) = temp_store();
        let raw_path = stateless_test_utils::fixtures::TestFixtures::mainnet_shared()
            .data_dir
            .join("genesis.json");
        let raw_bytes = std::fs::read(&raw_path).unwrap();
        let expected = stateless_core::ChainConfig::from_genesis_json(&raw_bytes).unwrap();

        let mut legacy: serde_json::Value = serde_json::from_slice(&raw_bytes).unwrap();
        legacy.as_object_mut().unwrap().remove("gasUsed");
        let cfg = legacy["config"].as_object_mut().unwrap();
        cfg.insert("daoForkSupport".into(), serde_json::json!(false));
        cfg.insert("terminalTotalDifficultyPassed".into(), serde_json::json!(false));
        let legacy_bytes = serde_json::to_vec(&legacy).unwrap();

        store.store_genesis(&legacy_bytes).unwrap();
        let loaded = crate::app::load_or_create_chain_config(&store, None).unwrap();
        assert_eq!(loaded, expected);
    }

    #[test]
    fn test_reset_to_anchor() {
        let (_dir, store) = temp_store();

        let anchor = BlockMeta {
            block_number: 50,
            block_hash: BlockHash::from([5u8; 32]),
            post_state_root: B256::from([6u8; 32]),
            post_withdrawals_root: B256::from([7u8; 32]),
        };

        let tip = BlockMeta { block_number: 100, ..anchor.clone() };
        ChainStore::advance_chain(&store, &[tip]).unwrap();

        ChainStore::reset_to_anchor(&store, &anchor).unwrap();

        let loaded_anchor = ChainStore::get_anchor(&store).unwrap().unwrap();
        let loaded_tip = store.get_canonical_tip().unwrap().unwrap();
        assert_eq!(loaded_anchor, anchor);
        assert_eq!(loaded_tip, anchor);
    }

    #[test]
    fn test_contract_cache_memory_hit() {
        let (_dir, store) = temp_store();
        let cache = ContractCache::new(Arc::new(store));

        let bytecode = Bytecode::new_raw(alloy_primitives::Bytes::from_static(&[0x60, 0x00]));
        let hash = bytecode.hash_slow();

        cache.insert(&[(hash, bytecode.clone())]).unwrap();

        let (found, missing) = cache.get(&[hash]).unwrap();
        assert_eq!(found.len(), 1);
        assert!(missing.is_empty());
        assert_eq!(found[&hash].bytes_slice(), bytecode.bytes_slice());
    }

    #[test]
    fn test_contract_cache_disk_fallback() {
        let dir = tempfile::tempdir().unwrap();
        let db_path = dir.path().join("test.redb");

        let bytecode = Bytecode::new_raw(alloy_primitives::Bytes::from_static(&[0x60, 0x00]));
        // The disk tier re-checks that stored bytecode hashes back to its key, so the
        // stored entry must be keyed by its real code hash.
        let hash = bytecode.hash_slow();

        {
            let store = ValidatorDB::new(&db_path).unwrap();
            store.add_contracts(&[(hash, bytecode.clone())]).unwrap();
        }

        let store = Arc::new(ValidatorDB::new(&db_path).unwrap());
        let cache = ContractCache::new(store);

        let (found, missing) = cache.get(&[hash]).unwrap();
        assert_eq!(found.len(), 1);
        assert!(missing.is_empty());

        let (found2, _) = cache.get(&[hash]).unwrap();
        assert_eq!(found2.len(), 1);
    }

    #[test]
    fn test_get_block_hash() {
        let (_dir, store) = temp_store();

        let blocks: Vec<BlockMeta> = (10..=13).map(make_block_meta).collect();
        ChainStore::advance_chain(&store, &blocks).unwrap();

        for b in &blocks {
            let hash = ChainStore::get_block_hash(&store, b.block_number).unwrap();
            assert_eq!(hash, Some(b.block_hash));
        }

        assert!(ChainStore::get_block_hash(&store, 99).unwrap().is_none());
    }

    #[test]
    fn test_get_earliest_block() {
        let (_dir, store) = temp_store();

        assert!(DivergenceLookups::get_earliest(&store).unwrap().is_none());

        let blocks: Vec<BlockMeta> = (5..=8).map(make_block_meta).collect();
        ChainStore::advance_chain(&store, &blocks).unwrap();

        let (number, hash) = DivergenceLookups::get_earliest(&store).unwrap().unwrap();
        assert_eq!(number, 5);
        assert_eq!(hash, blocks[0].block_hash);
    }

    #[test]
    fn test_rollback_chain() {
        let (_dir, store) = temp_store();

        store.reset_to_anchor(&make_block_meta(9)).unwrap();
        let blocks: Vec<BlockMeta> = (10..=15).map(make_block_meta).collect();
        ChainStore::advance_chain(&store, &blocks).unwrap();

        ChainStore::rollback_chain(&store, 12).unwrap();

        let tip = store.get_canonical_tip().unwrap().unwrap();
        assert_eq!(tip.block_number, 12);

        assert!(ChainStore::get_block_hash(&store, 13).unwrap().is_none());
        assert!(ChainStore::get_block_hash(&store, 14).unwrap().is_none());
        assert!(ChainStore::get_block_hash(&store, 15).unwrap().is_none());

        assert!(ChainStore::get_block_hash(&store, 10).unwrap().is_some());
        assert!(ChainStore::get_block_hash(&store, 12).unwrap().is_some());
    }

    #[test]
    fn test_advance_chain_inline_pruning() {
        let dir = tempfile::tempdir().unwrap();
        let store = ValidatorDB::with_max_chain_length(dir.path().join("test.redb"), 5).unwrap();

        let blocks: Vec<BlockMeta> = (1..=5).map(make_block_meta).collect();
        ChainStore::advance_chain(&store, &blocks).unwrap();
        assert!(ChainStore::get_block_hash(&store, 1).unwrap().is_some());

        let blocks: Vec<BlockMeta> = (6..=8).map(make_block_meta).collect();
        ChainStore::advance_chain(&store, &blocks).unwrap();

        for n in 1..=3 {
            assert!(
                ChainStore::get_block_hash(&store, n).unwrap().is_none(),
                "block {n} should be pruned"
            );
        }
        for n in 4..=8 {
            assert!(
                ChainStore::get_block_hash(&store, n).unwrap().is_some(),
                "block {n} should exist"
            );
        }

        let tip = store.get_canonical_tip().unwrap().unwrap();
        assert_eq!(tip.block_number, 8);
    }

    #[test]
    fn test_advance_chain_empty_is_noop() {
        let (_dir, store) = temp_store();

        ChainStore::advance_chain(&store, &[]).unwrap();
        assert!(store.get_canonical_tip().unwrap().is_none());
    }

    #[test]
    fn test_reset_to_anchor_clears_chain() {
        let (_dir, store) = temp_store();

        let blocks: Vec<BlockMeta> = (1..=10).map(make_block_meta).collect();
        ChainStore::advance_chain(&store, &blocks).unwrap();

        let anchor = make_block_meta(50);
        ChainStore::reset_to_anchor(&store, &anchor).unwrap();

        for n in 1..=10 {
            assert!(ChainStore::get_block_hash(&store, n).unwrap().is_none());
        }

        let tip = store.get_canonical_tip().unwrap().unwrap();
        assert_eq!(tip, anchor);
        let stored_anchor = ChainStore::get_anchor(&store).unwrap().unwrap();
        assert_eq!(stored_anchor, anchor);
    }

    #[test]
    fn test_genesis_load_when_none_stored() {
        let (_dir, store) = temp_store();
        assert!(store.load_genesis().unwrap().is_none());
    }
}
