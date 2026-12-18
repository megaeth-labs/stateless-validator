//! Block storage and chain tracking database for `debug-trace-server`.
//!
//! Provides persistent storage of block data, witnesses, and canonical chain state
//! for serving `debug_*` and `trace_*` RPC methods.

use std::path::Path;

use alloy_primitives::{B256, BlockHash, BlockNumber, map::HashMap};
use alloy_rpc_types_eth::Block;
use op_alloy_rpc_types::Transaction;
use rayon::prelude::*;
use redb::{ReadableTable, TableDefinition};
use revm::state::Bytecode;
use stateless_core::{
    DivergenceLookups, LightWitness,
    db::{
        BlockMeta, ChainStore, ContractStore, MissingDataKind, StoreError, StoreResult,
        StoreResultExt,
    },
};
use stateless_db::{RedbStore, decode_from_slice, encode_to_vec};

/// Complete block data. Maps BlockHash → JSON-serialized `Block<Transaction>`.
const BLOCK_DATA: TableDefinition<[u8; 32], Vec<u8>> = TableDefinition::new("block_data");

/// Light witness data. Maps BlockHash → bincode+lz4 serialized LightWitness.
const WITNESSES: TableDefinition<[u8; 32], Vec<u8>> = TableDefinition::new("witnesses");

/// Block registry for pruning. Maps (BlockNumber, BlockHash) → ().
const BLOCK_RECORDS: TableDefinition<(u64, [u8; 32]), ()> = TableDefinition::new("block_records");

/// Serializes `Block<Transaction>` using JSON.
fn encode_block_to_vec(block: &Block<Transaction>) -> StoreResult<Vec<u8>> {
    serde_json::to_vec(block).store_err()
}

/// Deserializes `Block<Transaction>` from JSON bytes.
fn decode_block_from_slice(bytes: &[u8]) -> StoreResult<Block<Transaction>> {
    serde_json::from_slice(bytes)
        .map_err(|e| StoreError::Corrupt(format!("block json decode: {e}")))
}

/// Block/witness storage — **debug-trace-server-only** (no other scenario stores raw
/// blocks/witnesses), so it lives here rather than as a stateless-core trait.
///
/// Supertraits: [`ChainStore`] (chain cursors) + [`DivergenceLookups`] (this bin bisects on
/// reorg, and the DB-range metric reads `get_earliest`). History pruning is not part of the
/// trait — the pruner works on the concrete [`ServerDB`] — leaving this the read/append
/// seam shared with `DataProvider` and chain sync.
pub trait BlockStore: ChainStore + DivergenceLookups {
    fn store_block_data(&self, blocks: &[(&Block<Transaction>, &LightWitness)]) -> StoreResult<()>;
    fn get_block_and_witness(
        &self,
        block_hash: BlockHash,
    ) -> StoreResult<(Block<Transaction>, LightWitness)>;
    fn get_block_number_by_hash(&self, block_hash: BlockHash) -> StoreResult<Option<BlockNumber>>;
}

/// Block storage and chain tracking database for debug-trace-server.
pub struct ServerDB {
    store: RedbStore,
}

impl ServerDB {
    /// Create a new redb instance or open an existing one.
    pub fn new(db_path: impl AsRef<Path>) -> StoreResult<Self> {
        let store = RedbStore::open_unbounded(db_path)?;

        let write_txn = store.begin_write()?;
        {
            let _block_data = write_txn.open_table(BLOCK_DATA).store_err()?;
            let _witnesses = write_txn.open_table(WITNESSES).store_err()?;
            let _block_records = write_txn.open_table(BLOCK_RECORDS).store_err()?;
        }
        write_txn.commit().store_err()?;

        Ok(Self { store })
    }

    /// Stores block data and witnesses.
    ///
    /// Takes the pairs by reference: every field is read straight into an encode below, so an
    /// owned slice would make each caller deep-copy a block and its witness (a node-by-node
    /// `BTreeMap` clone) to buy nothing.
    pub fn store_block_data(
        &self,
        tasks: &[(&Block<Transaction>, &LightWitness)],
    ) -> StoreResult<()> {
        if tasks.is_empty() {
            return Ok(());
        }

        let tasks = tasks
            .par_iter()
            .map(|(block, light_witness)| {
                Ok::<_, StoreError>((
                    block.header.number,
                    block.header.hash.0,
                    encode_block_to_vec(block)?,
                    encode_to_vec(light_witness)?,
                ))
            })
            .collect::<Result<Vec<_>, _>>()?;

        let write_txn = self.store.begin_write()?;
        {
            let mut block_data = write_txn.open_table(BLOCK_DATA).store_err()?;
            let mut witnesses = write_txn.open_table(WITNESSES).store_err()?;
            let mut block_records = write_txn.open_table(BLOCK_RECORDS).store_err()?;

            for (number, hash, block, light_witness) in tasks {
                block_data.insert(hash, block).store_err()?;
                witnesses.insert(hash, light_witness).store_err()?;
                block_records.insert((number, hash), ()).store_err()?;
            }
        }
        write_txn.commit().store_err()?;
        Ok(())
    }

    /// Gets the latest block in the local chain.
    pub fn get_local_tip(&self) -> StoreResult<Option<(BlockNumber, BlockHash)>> {
        Ok(self.store.get_canonical_tip()?.map(|m| (m.block_number, m.block_hash)))
    }

    /// Cleans up old block data to save storage space.
    ///
    /// Removes BLOCK_RECORDS + BLOCK_DATA + WITNESSES + CANONICAL_CHAIN rows strictly
    /// below `before_block`. Returns the number of BLOCK_RECORDS entries removed;
    /// orphaned CANONICAL_CHAIN rows (advanced but never stored) are removed too, but not
    /// counted.
    pub fn prune_history(&self, before_block: BlockNumber) -> StoreResult<u64> {
        // Single write txn: scan + delete under one snapshot so a concurrently-committed
        // row below `before_block` can't slip past the scan and leak as an orphan.
        let write_txn = self.store.begin_write()?;
        let pruned_count = {
            let mut block_records = write_txn.open_table(BLOCK_RECORDS).store_err()?;
            let mut block_data = write_txn.open_table(BLOCK_DATA).store_err()?;
            let mut witnesses = write_txn.open_table(WITNESSES).store_err()?;

            let keys_to_remove: Vec<(BlockNumber, [u8; 32])> = block_records
                .range(..(before_block, [0u8; 32]))
                .store_err()?
                .map(|result| result.map(|(key, _)| key.value()))
                .collect::<Result<Vec<_>, _>>()
                .store_err()?;
            let pruned_count = keys_to_remove.len() as u64;

            for (block_number, block_hash) in keys_to_remove {
                block_records.remove((block_number, block_hash)).store_err()?;
                block_data.remove(block_hash).store_err()?;
                witnesses.remove(block_hash).store_err()?;
            }

            // Every pruned record is below `before_block`, so this also drops CANONICAL_CHAIN
            // rows never tracked in BLOCK_RECORDS (advanced but never stored).
            RedbStore::prune_canonical_chain_below(&write_txn, before_block)?;

            pruned_count
        };
        write_txn.commit().store_err()?;
        Ok(pruned_count)
    }

    /// Earliest BLOCK_RECORDS entry — the lower edge of body/witness retention, distinct
    /// from `get_earliest` (the chain window's start).
    pub fn get_earliest_block_record(&self) -> StoreResult<Option<BlockNumber>> {
        let read_txn = self.store.begin_read()?;
        let records = read_txn.open_table(BLOCK_RECORDS).store_err()?;
        Ok(records.first().store_err()?.map(|(k, _)| k.value().0))
    }

    /// Retrieves block data and witness for a specific block hash.
    pub fn get_block_and_witness(
        &self,
        block_hash: BlockHash,
    ) -> StoreResult<(Block<Transaction>, LightWitness)> {
        let start = std::time::Instant::now();

        let read_txn = self.store.begin_read()?;
        let block_data = read_txn.open_table(BLOCK_DATA).store_err()?;
        let witnesses = read_txn.open_table(WITNESSES).store_err()?;
        let txn_ms = start.elapsed().as_millis();

        let block_bytes = block_data
            .get(block_hash.0)
            .store_err()?
            .ok_or(StoreError::MissingData { kind: MissingDataKind::Block, block_hash })?;
        let block_bytes_value = block_bytes.value();
        let block_bytes_len = block_bytes_value.len();
        let db_read_block_ms = start.elapsed().as_millis();

        let block = decode_block_from_slice(&block_bytes_value)?;
        let block_decode_ms = start.elapsed().as_millis();

        let witness_bytes = witnesses
            .get(block_hash.0)
            .store_err()?
            .ok_or(StoreError::MissingData { kind: MissingDataKind::Witness, block_hash })?;
        let witness_bytes_value = witness_bytes.value();
        let witness_bytes_len = witness_bytes_value.len();
        let db_read_witness_ms = start.elapsed().as_millis();

        let witness: LightWitness = decode_from_slice(&witness_bytes_value)?;
        let witness_decode_ms = start.elapsed().as_millis();

        tracing::debug!(
            txn_ms = txn_ms,
            db_read_block_ms = db_read_block_ms - txn_ms,
            block_decode_ms = block_decode_ms - db_read_block_ms,
            db_read_witness_ms = db_read_witness_ms - block_decode_ms,
            witness_decode_ms = witness_decode_ms - db_read_witness_ms,
            total_ms = witness_decode_ms,
            block_bytes_len = block_bytes_len,
            witness_bytes_len = witness_bytes_len,
            "get_block_and_witness timing breakdown"
        );

        Ok((block, witness))
    }

    /// Looks up the block number of a locally stored block by hash without decoding its
    /// transactions or witness. Returns `Ok(None)` when absent from `BLOCK_DATA`.
    pub fn get_block_number_by_hash(
        &self,
        block_hash: BlockHash,
    ) -> StoreResult<Option<BlockNumber>> {
        #[derive(serde::Deserialize)]
        struct BlockNumberOnly {
            number: alloy_primitives::U64,
        }

        let read_txn = self.store.begin_read()?;
        let block_data = read_txn.open_table(BLOCK_DATA).store_err()?;
        let Some(bytes) = block_data.get(block_hash.0).store_err()? else {
            return Ok(None);
        };
        let parsed: BlockNumberOnly = serde_json::from_slice(&bytes.value())
            .map_err(|e| StoreError::Corrupt(format!("block header number decode: {e}")))?;
        Ok(Some(parsed.number.to()))
    }
}

impl ContractStore for ServerDB {
    fn get_contracts(&self, hashes: &[B256]) -> StoreResult<(HashMap<B256, Bytecode>, Vec<B256>)> {
        self.store.get_contracts(hashes)
    }

    fn add_contracts(&self, codes: &[(B256, Bytecode)]) -> StoreResult<()> {
        self.store.add_contracts(codes)
    }
}

impl ChainStore for ServerDB {
    fn get_canonical_tip(&self) -> StoreResult<Option<BlockMeta>> {
        self.store.get_canonical_tip()
    }

    fn get_anchor(&self) -> StoreResult<Option<BlockMeta>> {
        self.store.get_anchor()
    }

    fn advance_chain(&self, blocks: &[BlockMeta]) -> StoreResult<()> {
        // Retention is handled by the background `history_pruner` task, not inline.
        self.store.advance_chain(blocks)
    }

    fn get_block_hash(&self, block_number: BlockNumber) -> StoreResult<Option<BlockHash>> {
        self.store.get_block_hash(block_number)
    }

    fn rollback_chain(&self, to_block: BlockNumber) -> StoreResult<()> {
        self.store.rollback_chain(to_block)
    }

    fn reset_to_anchor(&self, anchor: &BlockMeta) -> StoreResult<()> {
        self.store.reset_to_anchor(anchor)
    }
}

impl DivergenceLookups for ServerDB {
    fn get_hash(&self, block_number: BlockNumber) -> StoreResult<Option<BlockHash>> {
        self.store.get_hash(block_number)
    }

    fn get_earliest(&self) -> StoreResult<Option<(BlockNumber, BlockHash)>> {
        self.store.get_earliest()
    }
}

impl BlockStore for ServerDB {
    fn store_block_data(&self, blocks: &[(&Block<Transaction>, &LightWitness)]) -> StoreResult<()> {
        ServerDB::store_block_data(self, blocks)
    }

    fn get_block_and_witness(
        &self,
        block_hash: BlockHash,
    ) -> StoreResult<(Block<Transaction>, LightWitness)> {
        ServerDB::get_block_and_witness(self, block_hash)
    }

    fn get_block_number_by_hash(&self, block_hash: BlockHash) -> StoreResult<Option<BlockNumber>> {
        ServerDB::get_block_number_by_hash(self, block_hash)
    }
}

/// Block/meta/witness fixtures and the [`BlockStore`] stub, shared with the
/// `data_provider`, `chain_sync`, and `main` test modules.
#[cfg(test)]
pub(crate) mod test_support {
    use std::sync::atomic::{AtomicUsize, Ordering};

    use super::*;

    /// [`BlockStore`] stub: `canonical_hash` answers the canonical window, `canonical_tip`
    /// the tip height (as a [`make_block_meta`] meta), and `block_data` serves
    /// `get_block_and_witness` (`None` = missing); writes are no-ops. The read counters
    /// let tests assert which tier served a request.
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
            block_hash: BlockHash,
        ) -> StoreResult<(Block<Transaction>, LightWitness)> {
            self.block_reads.fetch_add(1, Ordering::Relaxed);
            self.block_data
                .clone()
                .ok_or(StoreError::MissingData { kind: MissingDataKind::Block, block_hash })
        }
        fn get_block_number_by_hash(
            &self,
            block_hash: BlockHash,
        ) -> StoreResult<Option<BlockNumber>> {
            Ok(self
                .block_data
                .as_ref()
                .filter(|(b, _)| b.header.hash == block_hash)
                .map(|(b, _)| b.header.number))
        }
    }

    pub(crate) fn make_block_meta(number: u64) -> BlockMeta {
        BlockMeta {
            block_number: number,
            block_hash: BlockHash::from([number as u8; 32]),
            post_state_root: B256::from([(number + 100) as u8; 32]),
            post_withdrawals_root: B256::from([(number + 200) as u8; 32]),
        }
    }

    pub(crate) fn make_test_block(number: u64, hash: B256) -> Block<Transaction> {
        let mut header = alloy_rpc_types_eth::Header::<alloy_consensus::Header>::default();
        header.inner.number = number;
        header.hash = hash;
        header.inner.withdrawals_root = Some(B256::ZERO);
        Block { header, ..Default::default() }
    }

    pub(crate) fn empty_light_witness() -> LightWitness {
        LightWitness { kvs: std::collections::BTreeMap::new(), levels: Default::default() }
    }
}

#[cfg(test)]
mod tests {
    use super::{test_support::*, *};

    fn temp_server_db() -> (tempfile::TempDir, ServerDB) {
        let dir = tempfile::tempdir().unwrap();
        let db = ServerDB::new(dir.path().join("server.redb")).unwrap();
        (dir, db)
    }

    #[test]
    fn test_server_db_local_tip() {
        let (_dir, db) = temp_server_db();

        assert!(db.get_local_tip().unwrap().is_none());

        let blocks: Vec<BlockMeta> = (1..=3).map(make_block_meta).collect();
        ChainStore::advance_chain(&db, &blocks).unwrap();

        let (number, hash) = db.get_local_tip().unwrap().unwrap();
        assert_eq!(number, 3);
        assert_eq!(hash, blocks[2].block_hash);
    }

    #[test]
    fn test_server_db_rollback() {
        let (_dir, db) = temp_server_db();

        let blocks: Vec<BlockMeta> = (1..=5).map(make_block_meta).collect();
        ChainStore::advance_chain(&db, &blocks).unwrap();

        ChainStore::rollback_chain(&db, 3).unwrap();
        let (number, _) = db.get_local_tip().unwrap().unwrap();
        assert_eq!(number, 3);

        assert!(ChainStore::get_block_hash(&db, 4).unwrap().is_none());
        assert!(ChainStore::get_block_hash(&db, 5).unwrap().is_none());
    }

    #[test]
    fn test_server_db_contract_codes() {
        let (_dir, db) = temp_server_db();

        let bytecode = Bytecode::new_raw(alloy_primitives::Bytes::from_static(&[0x60, 0x00]));
        // The read path re-checks that stored bytecode hashes back to its key, so the
        // stored entry must be keyed by its real code hash.
        let hash1 = bytecode.hash_slow();
        let hash2 = B256::from([2u8; 32]);

        ContractStore::add_contracts(&db, &[(hash1, bytecode.clone())]).unwrap();

        let (found, missing) = ContractStore::get_contracts(&db, &[hash1, hash2]).unwrap();
        assert_eq!(found.len(), 1);
        assert_eq!(missing, vec![hash2]);
        assert_eq!(found[&hash1].bytes_slice(), bytecode.bytes_slice());
    }

    #[test]
    fn test_server_db_chain_store_trait() {
        let (_dir, db) = temp_server_db();

        assert!(ChainStore::get_canonical_tip(&db).unwrap().is_none());
        assert!(ChainStore::get_anchor(&db).unwrap().is_none());

        let blocks: Vec<BlockMeta> = (10..=12).map(make_block_meta).collect();
        ChainStore::advance_chain(&db, &blocks).unwrap();

        let tip = ChainStore::get_canonical_tip(&db).unwrap().unwrap();
        assert_eq!(tip.block_number, 12);

        let earliest = DivergenceLookups::get_earliest(&db).unwrap().unwrap();
        assert_eq!(earliest.0, 10);

        let hash = ChainStore::get_block_hash(&db, 11).unwrap().unwrap();
        assert_eq!(hash, blocks[1].block_hash);

        ChainStore::rollback_chain(&db, 10).unwrap();
        let tip = ChainStore::get_canonical_tip(&db).unwrap().unwrap();
        assert_eq!(tip.block_number, 10);

        let anchor = make_block_meta(50);
        ChainStore::reset_to_anchor(&db, &anchor).unwrap();
        let tip = ChainStore::get_canonical_tip(&db).unwrap().unwrap();
        assert_eq!(tip, anchor);

        // The reset wipes the window and reseeds it with the anchor alone.
        assert_eq!(ChainStore::get_block_hash(&db, 10).unwrap(), None);
        assert_eq!(DivergenceLookups::get_earliest(&db).unwrap(), Some((50, anchor.block_hash)));
    }

    /// Orphaned chain rows (advanced but never stored as bodies) below the cutoff are
    /// removed even though the counted record-prune is 0.
    #[test]
    fn test_server_db_prune_history_orphan_cleanup_only() {
        let (_dir, db) = temp_server_db();

        let blocks: Vec<BlockMeta> = (1..=5).map(make_block_meta).collect();
        ChainStore::advance_chain(&db, &blocks).unwrap();

        let pruned = db.prune_history(3).unwrap();
        assert_eq!(pruned, 0, "no block records existed, so nothing counts as pruned");

        for n in 1..=2u64 {
            assert_eq!(ChainStore::get_block_hash(&db, n).unwrap(), None);
        }
        for n in 3..=5 {
            assert!(ChainStore::get_block_hash(&db, n).unwrap().is_some());
        }
    }

    #[test]
    fn test_prune_history_removes_range() {
        let (_dir, db) = temp_server_db();

        let blocks_data: Vec<_> = (1..=10)
            .map(|n| (make_test_block(n, B256::from([n as u8; 32])), empty_light_witness()))
            .collect();
        let pairs: Vec<_> = blocks_data.iter().map(|(b, w)| (b, w)).collect();
        db.store_block_data(&pairs).unwrap();

        let metas: Vec<BlockMeta> = (1..=10).map(make_block_meta).collect();
        ChainStore::advance_chain(&db, &metas).unwrap();

        let pruned = db.prune_history(6).unwrap();
        assert_eq!(pruned, 5);

        // Bodies and chain rows below 6 are gone; the remaining window stays contiguous
        // from 6.
        for n in 1..=5u64 {
            assert!(db.get_block_and_witness(BlockHash::from([n as u8; 32])).is_err());
            assert_eq!(ChainStore::get_block_hash(&db, n).unwrap(), None);
        }
        for n in 6..=10u64 {
            assert!(db.get_block_and_witness(BlockHash::from([n as u8; 32])).is_ok());
            assert!(ChainStore::get_block_hash(&db, n).unwrap().is_some());
        }
        assert_eq!(DivergenceLookups::get_earliest(&db).unwrap().unwrap().0, 6);
        assert_eq!(db.get_earliest_block_record().unwrap(), Some(6));
    }

    #[test]
    fn test_server_db_store_and_get_block_and_witness() {
        let (_dir, db) = temp_server_db();

        let block_hash = B256::from([42u8; 32]);
        let block = make_test_block(10, block_hash);
        let witness = empty_light_witness();

        db.store_block_data(&[(&block, &witness)]).unwrap();

        let (retrieved_block, _retrieved_witness) =
            db.get_block_and_witness(BlockHash::from(block_hash)).unwrap();
        assert_eq!(retrieved_block.header.number, 10);
        assert_eq!(retrieved_block.header.hash, block_hash);
        assert_eq!(db.get_block_number_by_hash(BlockHash::from(block_hash)).unwrap(), Some(10));
        assert_eq!(db.get_block_number_by_hash(BlockHash::from([0xEEu8; 32])).unwrap(), None);
    }

    #[test]
    fn test_server_db_get_block_and_witness_missing() {
        let (_dir, db) = temp_server_db();

        let missing_hash = BlockHash::from([0xFFu8; 32]);
        let result = db.get_block_and_witness(missing_hash);
        assert!(result.is_err());

        let err = result.unwrap_err();
        match err {
            StoreError::MissingData { kind: MissingDataKind::Block, block_hash } => {
                assert_eq!(block_hash, missing_hash);
            }
            other => panic!("expected MissingData error, got: {other}"),
        }
    }

    #[test]
    fn test_server_db_store_empty_blocks() {
        let (_dir, db) = temp_server_db();
        db.store_block_data(&[]).unwrap();
    }

    #[test]
    fn test_server_db_rollback_chain_via_trait() {
        let (_dir, db) = temp_server_db();

        let blocks_data: Vec<_> = (1..=5)
            .map(|n| {
                let block = make_test_block(n, B256::from([n as u8; 32]));
                let witness = empty_light_witness();
                (block, witness)
            })
            .collect();
        let pairs: Vec<_> = blocks_data.iter().map(|(b, w)| (b, w)).collect();
        db.store_block_data(&pairs).unwrap();

        let metas: Vec<BlockMeta> = (1..=5).map(make_block_meta).collect();
        ChainStore::advance_chain(&db, &metas).unwrap();

        ChainStore::rollback_chain(&db, 3).unwrap();

        let (number, _) = db.get_local_tip().unwrap().unwrap();
        assert_eq!(number, 3);

        assert!(ChainStore::get_block_hash(&db, 4).unwrap().is_none());
        assert!(ChainStore::get_block_hash(&db, 5).unwrap().is_none());
    }
}
