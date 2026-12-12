//! Minimal redb-backed persistence for the stateless validator.
use std::path::Path;

use alloy_genesis::Genesis;
use redb::TableDefinition;
use stateless_core::db::{StoreResult, StoreResultExt};
use stateless_db::{DEFAULT_MAX_CHAIN_LENGTH, RedbStore, ValidatedChain};
const GENESIS_CONFIG: TableDefinition<&str, Vec<u8>> = TableDefinition::new("genesis_config");
pub struct ValidatorDB {
    store: RedbStore,
}
impl ValidatorDB {
    pub fn new(db_path: impl AsRef<Path>) -> StoreResult<Self> {
        Self::with_max_chain_length(db_path, DEFAULT_MAX_CHAIN_LENGTH)
    }
    pub fn with_max_chain_length(
        db_path: impl AsRef<Path>,
        max_chain_length: u64,
    ) -> StoreResult<Self> {
        let store = RedbStore::open_validated(db_path, max_chain_length)?;
        let tx = store.begin_write()?;
        let _ = tx.open_table(GENESIS_CONFIG).store_err()?;
        tx.commit().store_err()?;
        Ok(Self { store })
    }
    pub fn store_genesis(&self, genesis: &Genesis) -> StoreResult<()> {
        let bytes = serde_json::to_vec(genesis).store_err()?;
        let tx = self.store.begin_write()?;
        tx.open_table(GENESIS_CONFIG).store_err()?.insert("genesis", bytes).store_err()?;
        tx.commit().store_err()?;
        Ok(())
    }
    pub fn validated_chain(&self) -> StoreResult<ValidatedChain> {
        self.store.validated_chain()
    }
    pub fn load_genesis(&self) -> StoreResult<Option<Genesis>> {
        let tx = self.store.begin_read()?;
        tx.open_table(GENESIS_CONFIG)
            .store_err()?
            .get("genesis")
            .store_err()?
            .map(|d| serde_json::from_slice(d.value().as_slice()).store_err())
            .transpose()
    }
}
stateless_db::delegate_redb_store!(ValidatorDB, store);

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use alloy_primitives::B256;
    use revm::state::Bytecode;
    use stateless_core::{ChainStore, ContractStore, DivergenceLookups};
    use stateless_db::ContractCache;

    use super::*;
    use crate::test_support::{make_block_meta, temp_store_retaining};
    #[test]
    fn anchor_chain_rollback_prune_genesis_and_contracts() {
        let (_dir, store) = temp_store_retaining(5);
        assert!(
            store.get_anchor().unwrap().is_none() &&
                store.get_canonical_tip().unwrap().is_none() &&
                DivergenceLookups::get_earliest(&store).unwrap().is_none()
        );
        store.advance_chain(&[]).unwrap();
        assert!(store.get_canonical_tip().unwrap().is_none());
        let anchor = make_block_meta(1);
        store.reset_to_anchor(&anchor).unwrap();
        assert_eq!(store.get_anchor().unwrap(), Some(anchor.clone()));
        assert_eq!(store.get_canonical_tip().unwrap(), Some(anchor));
        store.advance_chain(&(2..=8).map(make_block_meta).collect::<Vec<_>>()).unwrap();
        assert_eq!(store.get_canonical_tip().unwrap().unwrap().block_number, 8);
        assert_eq!(DivergenceLookups::get_earliest(&store).unwrap().unwrap().0, 4);
        for n in 1..=3 {
            assert!(store.get_block_hash(n).unwrap().is_none());
        }
        for n in 4..=8 {
            assert_eq!(store.get_block_hash(n).unwrap(), Some(make_block_meta(n).block_hash));
        }
        store.rollback_chain(6).unwrap();
        assert_eq!(store.get_canonical_tip().unwrap().unwrap().block_number, 6);
        assert!(store.get_block_hash(7).unwrap().is_none());
        let new_anchor = make_block_meta(50);
        store.reset_to_anchor(&new_anchor).unwrap();
        assert!(store.get_block_hash(5).unwrap().is_none());
        assert_eq!(store.get_anchor().unwrap(), Some(new_anchor.clone()));
        assert_eq!(store.get_canonical_tip().unwrap(), Some(new_anchor));
        let dir = tempfile::tempdir().unwrap();
        let db_path = dir.path().join("test.redb");
        let bc1 = Bytecode::new_raw(alloy_primitives::Bytes::from_static(&[0x60, 0x00]));
        let bc2 = Bytecode::new_raw(alloy_primitives::Bytes::from_static(&[0x60, 0x01]));
        let (h1, h2, h3) = (bc1.hash_slow(), bc2.hash_slow(), B256::from([3u8; 32]));
        {
            let db = ValidatorDB::new(&db_path).unwrap();
            assert!(db.load_genesis().unwrap().is_none());
            let g = Genesis::default();
            db.store_genesis(&g).unwrap();
            assert_eq!(db.load_genesis().unwrap().unwrap().config.chain_id, g.config.chain_id);
            db.add_contracts(&[(h1, bc1.clone())]).unwrap();
        }
        let db = Arc::new(ValidatorDB::new(&db_path).unwrap());
        let cache = ContractCache::new(Arc::clone(&db) as Arc<dyn ContractStore>);
        cache.insert(&[(h2, bc2.clone())]).unwrap();
        let (found, missing) = cache.get(&[h1, h2, h3]).unwrap();
        assert_eq!((found.len(), missing), (2, vec![h3]));
        assert_eq!(found[&h1].bytes_slice(), bc1.bytes_slice());
        assert_eq!(found[&h2].bytes_slice(), bc2.bytes_slice());
        assert_eq!(cache.get(&[h1]).unwrap().0.len(), 1);
    }
}
