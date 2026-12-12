//! Block storage and chain tracking database for `debug-trace-server`.
use std::path::Path;

use alloy_primitives::{BlockHash, BlockNumber};
use alloy_rpc_types_eth::Block;
use op_alloy_rpc_types::Transaction;
use rayon::prelude::*;
use redb::{ReadableTable, TableDefinition};
use stateless_core::{
    DivergenceLookups, LightWitness,
    db::{ChainStore, MissingDataKind, StoreError, StoreResult, StoreResultExt},
};
use stateless_db::{RedbStore, decode_from_slice, encode_to_vec};
const BLOCK_DATA: TableDefinition<[u8; 32], Vec<u8>> = TableDefinition::new("block_data");
const WITNESSES: TableDefinition<[u8; 32], Vec<u8>> = TableDefinition::new("witnesses");
const BLOCK_RECORDS: TableDefinition<(u64, [u8; 32]), ()> = TableDefinition::new("block_records");
pub trait BlockStore: ChainStore + DivergenceLookups {
    fn store_block_data(&self, blocks: &[(&Block<Transaction>, &LightWitness)]) -> StoreResult<()>;
    fn get_block_and_witness(
        &self,
        bh: BlockHash,
    ) -> StoreResult<(Block<Transaction>, LightWitness)>;
}
pub struct ServerDB {
    store: RedbStore,
}
impl ServerDB {
    pub fn new(db_path: impl AsRef<Path>) -> StoreResult<Self> {
        let store = RedbStore::open_unbounded(db_path)?;
        let tx = store.begin_write()?;
        {
            let _ = (
                tx.open_table(BLOCK_DATA).store_err()?,
                tx.open_table(WITNESSES).store_err()?,
                tx.open_table(BLOCK_RECORDS).store_err()?,
            );
        }
        tx.commit().store_err()?;
        Ok(Self { store })
    }
    pub fn store_block_data(
        &self,
        tasks: &[(&Block<Transaction>, &LightWitness)],
    ) -> StoreResult<()> {
        if tasks.is_empty() {
            return Ok(());
        }
        let enc = tasks
            .par_iter()
            .map(|(b, w)| {
                Ok::<_, StoreError>((
                    b.header.number,
                    b.header.hash.0,
                    serde_json::to_vec(b).store_err()?,
                    encode_to_vec(w)?,
                ))
            })
            .collect::<Result<Vec<_>, _>>()?;
        let tx = self.store.begin_write()?;
        {
            let (mut bd, mut wt, mut br) = (
                tx.open_table(BLOCK_DATA).store_err()?,
                tx.open_table(WITNESSES).store_err()?,
                tx.open_table(BLOCK_RECORDS).store_err()?,
            );
            for (n, h, b, w) in enc {
                bd.insert(h, b).store_err()?;
                wt.insert(h, w).store_err()?;
                br.insert((n, h), ()).store_err()?;
            }
        }
        tx.commit().store_err()?;
        Ok(())
    }
    pub fn get_local_tip(&self) -> StoreResult<Option<(BlockNumber, BlockHash)>> {
        Ok(self.store.get_canonical_tip()?.map(|m| (m.block_number, m.block_hash)))
    }
    pub fn prune_history(&self, before: BlockNumber) -> StoreResult<u64> {
        let tx = self.store.begin_write()?;
        let n = {
            let (mut br, mut bd, mut wt) = (
                tx.open_table(BLOCK_RECORDS).store_err()?,
                tx.open_table(BLOCK_DATA).store_err()?,
                tx.open_table(WITNESSES).store_err()?,
            );
            let ks: Vec<_> = br
                .range(..(before, [0u8; 32]))
                .store_err()?
                .map(|r| r.map(|(k, _)| k.value()))
                .collect::<Result<Vec<_>, _>>()
                .store_err()?;
            let c = ks.len() as u64;
            for (n, h) in ks {
                br.remove((n, h)).store_err()?;
                bd.remove(h).store_err()?;
                wt.remove(h).store_err()?;
            }
            RedbStore::prune_canonical_chain_below(&tx, before)?;
            c
        };
        tx.commit().store_err()?;
        Ok(n)
    }
    pub fn get_earliest_block_record(&self) -> StoreResult<Option<BlockNumber>> {
        Ok(self
            .store
            .begin_read()?
            .open_table(BLOCK_RECORDS)
            .store_err()?
            .first()
            .store_err()?
            .map(|(k, _)| k.value().0))
    }
    pub fn get_block_and_witness(
        &self,
        bh: BlockHash,
    ) -> StoreResult<(Block<Transaction>, LightWitness)> {
        let tx = self.store.begin_read()?;
        let bb = tx
            .open_table(BLOCK_DATA)
            .store_err()?
            .get(bh.0)
            .store_err()?
            .ok_or(StoreError::MissingData { kind: MissingDataKind::Block, block_hash: bh })?;
        let wb =
            tx.open_table(WITNESSES).store_err()?.get(bh.0).store_err()?.ok_or(
                StoreError::MissingData { kind: MissingDataKind::Witness, block_hash: bh },
            )?;
        let block = stateless_common::parse_block_json(&bb.value(), false)
            .map_err(|e| StoreError::Corrupt(format!("block json decode: {e}")))?;
        Ok((block, decode_from_slice(&wb.value())?))
    }
}
stateless_db::delegate_redb_store!(ServerDB, store);
impl BlockStore for ServerDB {
    fn store_block_data(&self, b: &[(&Block<Transaction>, &LightWitness)]) -> StoreResult<()> {
        ServerDB::store_block_data(self, b)
    }
    fn get_block_and_witness(
        &self,
        bh: BlockHash,
    ) -> StoreResult<(Block<Transaction>, LightWitness)> {
        ServerDB::get_block_and_witness(self, bh)
    }
}

#[cfg(test)]
pub(crate) mod test_support {
    use std::sync::atomic::{AtomicUsize, Ordering};

    use alloy_primitives::B256;
    use stateless_core::db::BlockMeta;

    use super::*;
    #[derive(Default)]
    pub(crate) struct StubBlockStore {
        pub canonical_hash: Option<BlockHash>,
        pub canonical_tip: Option<u64>,
        pub block_data: Option<(Block<Transaction>, LightWitness)>,
        pub block_reads: AtomicUsize,
        pub tip_reads: AtomicUsize,
    }
    impl ChainStore for StubBlockStore {
        fn get_canonical_tip(&self) -> StoreResult<Option<BlockMeta>> {
            self.tip_reads.fetch_add(1, Ordering::Relaxed);
            Ok(self.canonical_tip.map(make_block_meta))
        }
        fn get_anchor(&self) -> StoreResult<Option<BlockMeta>> {
            Ok(None)
        }
        fn advance_chain(&self, _: &[BlockMeta]) -> StoreResult<()> {
            Ok(())
        }
        fn get_block_hash(&self, _: BlockNumber) -> StoreResult<Option<BlockHash>> {
            Ok(self.canonical_hash)
        }
        fn rollback_chain(&self, _: BlockNumber) -> StoreResult<()> {
            Ok(())
        }
        fn reset_to_anchor(&self, _: &BlockMeta) -> StoreResult<()> {
            Ok(())
        }
    }
    impl DivergenceLookups for StubBlockStore {
        fn get_hash(&self, _: BlockNumber) -> StoreResult<Option<BlockHash>> {
            Ok(self.canonical_hash)
        }
        fn get_earliest(&self) -> StoreResult<Option<(BlockNumber, BlockHash)>> {
            Ok(None)
        }
    }
    impl BlockStore for StubBlockStore {
        fn store_block_data(&self, _: &[(&Block<Transaction>, &LightWitness)]) -> StoreResult<()> {
            Ok(())
        }
        fn get_block_and_witness(
            &self,
            bh: BlockHash,
        ) -> StoreResult<(Block<Transaction>, LightWitness)> {
            self.block_reads.fetch_add(1, Ordering::Relaxed);
            self.block_data
                .clone()
                .ok_or(StoreError::MissingData { kind: MissingDataKind::Block, block_hash: bh })
        }
    }
    pub(crate) fn make_block_meta(n: u64) -> BlockMeta {
        BlockMeta {
            block_number: n,
            block_hash: BlockHash::from([n as u8; 32]),
            post_state_root: B256::from([(n + 100) as u8; 32]),
            post_withdrawals_root: B256::from([(n + 200) as u8; 32]),
        }
    }
    pub(crate) fn make_test_block(n: u64, h: B256) -> Block<Transaction> {
        let mut header = alloy_rpc_types_eth::Header::<alloy_consensus::Header>::default();
        (header.inner.number, header.hash, header.inner.withdrawals_root) =
            (n, h, Some(B256::ZERO));
        Block { header, ..Default::default() }
    }
    pub(crate) fn empty_light_witness() -> LightWitness {
        LightWitness::default()
    }
}

#[cfg(test)]
mod tests {
    use alloy_primitives::B256;
    use revm::state::Bytecode;
    use stateless_core::db::ContractStore;

    use super::{test_support::*, *};
    fn temp_db() -> (tempfile::TempDir, ServerDB) {
        let d = tempfile::tempdir().unwrap();
        let db = ServerDB::new(d.path().join("server.redb")).unwrap();
        (d, db)
    }
    #[test]
    fn server_db_chain_contracts_blocks_and_pruning() {
        let (_dir, db) = temp_db();
        assert!(db.get_local_tip().unwrap().is_none());
        db.store_block_data(&[]).unwrap();
        let bc = Bytecode::new_raw(alloy_primitives::Bytes::from_static(&[0x60, 0x00]));
        let (h1, h2) = (bc.hash_slow(), B256::from([2u8; 32]));
        ContractStore::add_contracts(&db, &[(h1, bc.clone())]).unwrap();
        let (found, miss) = ContractStore::get_contracts(&db, &[h1, h2]).unwrap();
        assert_eq!((miss, found[&h1].bytes_slice()), (vec![h2], bc.bytes_slice()));
        let bd: Vec<_> = (1..=10)
            .map(|n| (make_test_block(n, B256::from([n as u8; 32])), empty_light_witness()))
            .collect();
        let pairs: Vec<_> = bd.iter().map(|(b, w)| (b, w)).collect();
        db.store_block_data(&pairs).unwrap();
        ChainStore::advance_chain(&db, &(1..=10).map(make_block_meta).collect::<Vec<_>>()).unwrap();
        assert_eq!((db.get_local_tip().unwrap().unwrap().0, db.prune_history(6).unwrap()), (10, 5));
        for n in 1..=5u64 {
            assert!(matches!(
                db.get_block_and_witness(BlockHash::from([n as u8; 32])),
                Err(StoreError::MissingData { kind: MissingDataKind::Block, .. })
            ));
            assert_eq!(ChainStore::get_block_hash(&db, n).unwrap(), None);
        }
        for n in 6..=10u64 {
            assert_eq!(
                db.get_block_and_witness(BlockHash::from([n as u8; 32])).unwrap().0.header.number,
                n
            );
            assert!(ChainStore::get_block_hash(&db, n).unwrap().is_some());
        }
        assert_eq!(
            (
                DivergenceLookups::get_earliest(&db).unwrap().unwrap().0,
                db.get_earliest_block_record().unwrap()
            ),
            (6, Some(6))
        );
        ChainStore::rollback_chain(&db, 8).unwrap();
        assert_eq!(
            (db.get_local_tip().unwrap().unwrap().0, ChainStore::get_block_hash(&db, 9).unwrap()),
            (8, None)
        );
        let anchor = make_block_meta(50);
        ChainStore::reset_to_anchor(&db, &anchor).unwrap();
        assert_eq!(
            (
                ChainStore::get_canonical_tip(&db).unwrap(),
                DivergenceLookups::get_earliest(&db).unwrap()
            ),
            (Some(anchor.clone()), Some((50, anchor.block_hash)))
        );
        let (_d2, db2) = temp_db();
        ChainStore::advance_chain(&db2, &(1..=5).map(make_block_meta).collect::<Vec<_>>()).unwrap();
        assert_eq!(
            (db2.prune_history(3).unwrap(), ChainStore::get_block_hash(&db2, 2).unwrap()),
            (0, None)
        );
        assert!(ChainStore::get_block_hash(&db2, 3).unwrap().is_some());
    }
}
