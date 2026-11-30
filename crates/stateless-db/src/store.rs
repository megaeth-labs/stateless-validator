//! Shared redb persistence core ([`RedbStore`]) used by both `ValidatorDB` and `ServerDB`.
//!
//! Owns the three tables common to both binaries (`ANCHOR_BLOCK`, `CANONICAL_CHAIN`,
//! `CONTRACTS`) and implements [`ContractStore`], [`ChainStore`], and [`DivergenceLookups`]
//! directly, while exposing [`RedbStore::begin_read`] and [`RedbStore::begin_write`] for
//! binary-specific extension tables.

use std::path::Path;

use alloy_primitives::{B256, BlockHash, BlockNumber, map::HashMap};
use redb::{Database, ReadableDatabase, ReadableTable};
use revm::state::Bytecode;
use stateless_core::{
    DivergenceLookups,
    db::{
        BlockMeta, ChainStore, ContractLookup, ContractStore, StoreError, StoreResult,
        StoreResultExt,
    },
};
use tracing::warn;

use crate::{
    serialize::{decode_from_slice, encode_to_vec},
    tables::{
        ANCHOR_BLOCK, CANONICAL_CHAIN, CONTRACTS, block_meta_from_tuple, block_meta_to_tuple,
    },
};

/// The validated chain `(anchor, validated]`: `anchor` is the trusted block validation started
/// from, and every block above it up to `validated` has been validated.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ValidatedChain {
    /// The trusted block the chain starts from. `None` before one has been set.
    pub anchor: Option<BlockMeta>,
    /// The highest validated block, always above `anchor`. `None` while nothing above the
    /// anchor has been validated, and whenever there is no anchor.
    pub validated: Option<BlockMeta>,
}

/// Shared redb-backed core store owning `ANCHOR_BLOCK`, `CANONICAL_CHAIN`, and `CONTRACTS`.
///
/// Configured at construction for either:
/// - **Validated mode** ([`Self::open_validated`]): inline pruning in `advance_chain` to
///   `max_chain_length` and anchor-guarded rewinds in `rollback_chain` (used by `ValidatorDB`).
/// - **Unbounded mode** ([`Self::open_unbounded`]): no inline pruning (retention managed separately
///   via [`Self::prune_canonical_chain_in`]) and simple truncation in `rollback_chain` (used by
///   `ServerDB`).
pub struct RedbStore {
    database: Database,
    max_chain_length: Option<u64>,
    anchor_guarded_rollback: bool,
}

impl RedbStore {
    /// Opens or creates a store with inline `CANONICAL_CHAIN` pruning and anchor-guarded
    /// rollbacks (the validator policy).
    pub fn open_validated(path: impl AsRef<Path>, max_chain_length: u64) -> StoreResult<Self> {
        Self::open(path, Some(max_chain_length), true)
    }

    /// Opens or creates a store with external pruning and unguarded rollbacks (the trace-server
    /// policy).
    pub fn open_unbounded(path: impl AsRef<Path>) -> StoreResult<Self> {
        Self::open(path, None, false)
    }

    fn open(
        path: impl AsRef<Path>,
        max_chain_length: Option<u64>,
        anchor_guarded_rollback: bool,
    ) -> StoreResult<Self> {
        let database = Database::create(path).store_err()?;
        let write_txn = database.begin_write().store_err()?;
        {
            let _ = write_txn.open_table(ANCHOR_BLOCK).store_err()?;
            let _ = write_txn.open_table(CANONICAL_CHAIN).store_err()?;
            let _ = write_txn.open_table(CONTRACTS).store_err()?;
        }
        write_txn.commit().store_err()?;
        Ok(Self { database, max_chain_length, anchor_guarded_rollback })
    }

    /// Begins a read transaction on the underlying redb database (for binary-specific tables).
    pub fn begin_read(&self) -> StoreResult<redb::ReadTransaction> {
        self.database.begin_read().store_err()
    }

    /// Begins a write transaction on the underlying redb database (for binary-specific tables).
    pub fn begin_write(&self) -> StoreResult<redb::WriteTransaction> {
        self.database.begin_write().store_err()
    }

    /// Reads the validated chain `(anchor, validated]` from `ANCHOR_BLOCK` and `CANONICAL_CHAIN`
    /// in one transaction, so the two ends always describe the same chain.
    ///
    /// `validated` is the canonical tip when that is above the anchor. The tip equals the anchor
    /// while nothing has been validated above it (the anchor's row is the chain's first row),
    /// which reads as `None`.
    pub fn validated_chain(&self) -> StoreResult<ValidatedChain> {
        let read_txn = self.database.begin_read().store_err()?;
        let anchor = anchor_in(&read_txn)?;
        let validated = canonical_tip_in(&read_txn)?.filter(|tip| {
            anchor.as_ref().is_some_and(|anchor| tip.block_number > anchor.block_number)
        });
        Ok(ValidatedChain { anchor, validated })
    }

    /// Removes `CANONICAL_CHAIN` rows for `block_numbers` plus any remaining rows strictly below
    /// `before_block`, participating in the caller's write transaction so external pruners keep
    /// `CANONICAL_CHAIN` and binary-specific tables consistent in one atomic commit.
    pub fn prune_canonical_chain_in(
        write_txn: &redb::WriteTransaction,
        before_block: BlockNumber,
        block_numbers: impl IntoIterator<Item = BlockNumber>,
    ) -> StoreResult<()> {
        let mut canonical_chain = write_txn.open_table(CANONICAL_CHAIN).store_err()?;
        for block_number in block_numbers {
            canonical_chain.remove(block_number).store_err()?;
        }
        // Remove orphaned CANONICAL_CHAIN entries strictly below `before_block`, so the chain
        // window stays contiguous-from-its-first-row.
        loop {
            let block_number = match canonical_chain.first().store_err()? {
                Some((k, _)) => {
                    let n = k.value();
                    if n >= before_block {
                        break;
                    }
                    n
                }
                None => break,
            };
            canonical_chain.remove(block_number).store_err()?;
        }
        Ok(())
    }

    /// Rewinds the validated chain to `to_block` in one write transaction: every `CANONICAL_CHAIN`
    /// row above it is dropped, leaving `to_block` as the highest validated block, or as no
    /// validated block at all when it is the anchor.
    ///
    /// The anchor is a valid target even once retention has pruned its row: the row is restored,
    /// so the chain starts over from the anchor exactly as a freshly anchored one does. The anchor
    /// itself is never moved. A target below it, or one above it that the retained rows no longer
    /// reach, has no row to rewind to and is refused as [`StoreError::Corrupt`] with nothing
    /// written.
    fn rewind_validated_chain(&self, to_block: BlockNumber) -> StoreResult<()> {
        let write_txn = self.database.begin_write().store_err()?;
        {
            let anchor = anchor_row(&write_txn.open_table(ANCHOR_BLOCK).store_err()?)?;
            let anchor = anchor.ok_or_else(|| {
                StoreError::Corrupt(format!("cannot rewind to block {to_block}: no anchor is set"))
            })?;
            if to_block < anchor.block_number {
                return Err(StoreError::Corrupt(format!(
                    "cannot rewind to block {to_block}: it is below the anchor {}",
                    anchor.block_number
                )));
            }

            let mut chain = write_txn.open_table(CANONICAL_CHAIN).store_err()?;
            chain.retain_in((to_block + 1).., |_, _| false).store_err()?;

            if chain.get(to_block).store_err()?.is_none() {
                if to_block != anchor.block_number {
                    return Err(StoreError::Corrupt(format!(
                        "cannot rewind to block {to_block}: it is above the anchor {} but below \
                         the retained canonical chain",
                        anchor.block_number
                    )));
                }
                insert_chain_row(&mut chain, &anchor)?;
            }
        }
        write_txn.commit().store_err()?;
        Ok(())
    }

    /// Removes all `CANONICAL_CHAIN` entries strictly above `to_block`.
    fn truncate_chain(&self, to_block: BlockNumber) -> StoreResult<()> {
        let write_txn = self.database.begin_write().store_err()?;
        {
            let mut chain = write_txn.open_table(CANONICAL_CHAIN).store_err()?;
            chain.retain_in((to_block + 1).., |_, _| false).store_err()?;
        }
        write_txn.commit().store_err()?;
        Ok(())
    }
}

impl ContractStore for RedbStore {
    /// Retrieves cached contract bytecodes. Returns `(found, missing)`.
    ///
    /// The disk tier is self-validating: a row that no longer decodes (serde layout drift in an
    /// upgraded dependency, on-disk corruption) or whose decoded bytecode no longer hashes back
    /// to its key is reported as missing instead of failing the lookup. Both binaries re-fetch
    /// misses through the hash-verified RPC tier and write the result back over the stale row,
    /// so such rows degrade to a one-time re-fetch instead of halting the node. Storage-engine
    /// errors still propagate.
    fn get_contracts(&self, hashes: &[B256]) -> StoreResult<ContractLookup> {
        let read_txn = self.database.begin_read().store_err()?;
        let Some(table) = open_read_table(&read_txn, CONTRACTS)? else {
            return Ok((HashMap::default(), hashes.to_vec()));
        };

        let mut found: HashMap<B256, Bytecode> = HashMap::default();
        let mut missing = Vec::new();

        for &hash in hashes {
            let Some(data) = table.get(hash.0).store_err()? else {
                missing.push(hash);
                continue;
            };
            match decode_from_slice::<Bytecode>(data.value().as_slice()) {
                Ok(bytecode) if bytecode.hash_slow() == hash => {
                    found.insert(hash, bytecode);
                }
                Ok(_) => {
                    warn!(
                        code_hash = %hash,
                        "stored contract bytecode does not hash back to its key; treating as a miss"
                    );
                    missing.push(hash);
                }
                Err(error) => {
                    warn!(
                        code_hash = %hash,
                        %error,
                        "stored contract bytecode failed to decode; treating as a miss"
                    );
                    missing.push(hash);
                }
            }
        }

        Ok((found, missing))
    }

    /// Stores contract bytecodes in the `CONTRACTS` table.
    ///
    /// Every `(hash, bytecode)` pair must satisfy `hash == keccak256(bytecode)`: reads re-check
    /// it and treat a violating row as a miss, so a pair written here that breaks it would only
    /// ever cost a re-fetch. Callers hand this bytecode that already passed the hash-verified RPC
    /// tier, so the invariant is asserted in debug builds rather than re-hashed on every release
    /// write.
    fn add_contracts(&self, codes: &[(B256, Bytecode)]) -> StoreResult<()> {
        if codes.is_empty() {
            return Ok(());
        }
        let write_txn = self.database.begin_write().store_err()?;
        {
            let mut table = write_txn.open_table(CONTRACTS).store_err()?;
            for (hash, bytecode) in codes {
                debug_assert_eq!(
                    bytecode.hash_slow(),
                    *hash,
                    "CONTRACTS rows are keyed by the bytecode hash"
                );
                let encoded = encode_to_vec(bytecode)?;
                table.insert(hash.0, encoded).store_err()?;
            }
        }
        write_txn.commit().store_err()?;
        Ok(())
    }
}

impl ChainStore for RedbStore {
    fn get_canonical_tip(&self) -> StoreResult<Option<BlockMeta>> {
        canonical_tip_in(&self.database.begin_read().store_err()?)
    }

    fn get_anchor(&self) -> StoreResult<Option<BlockMeta>> {
        anchor_in(&self.database.begin_read().store_err()?)
    }

    fn advance_chain(&self, blocks: &[BlockMeta]) -> StoreResult<()> {
        use redb::ReadableTableMetadata;

        if blocks.is_empty() {
            return Ok(());
        }
        let write_txn = self.database.begin_write().store_err()?;
        {
            let mut chain = write_txn.open_table(CANONICAL_CHAIN).store_err()?;
            for block in blocks {
                insert_chain_row(&mut chain, block)?;
            }

            if let Some(max_len) = self.max_chain_length {
                let len = chain.len().store_err()?;
                if len > max_len {
                    let excess = len - max_len;
                    let to_remove: Vec<u64> = chain
                        .iter()
                        .store_err()?
                        .take(excess as usize)
                        .map(|r| r.map(|(k, _)| k.value()))
                        .collect::<std::result::Result<_, _>>()
                        .store_err()?;
                    for n in to_remove {
                        chain.remove(n).store_err()?;
                    }
                }
            }
        }
        write_txn.commit().store_err()?;
        Ok(())
    }

    fn get_block_hash(&self, block_number: BlockNumber) -> StoreResult<Option<BlockHash>> {
        let read_txn = self.database.begin_read().store_err()?;
        let Some(chain) = open_read_table(&read_txn, CANONICAL_CHAIN)? else {
            return Ok(None);
        };
        Ok(chain.get(block_number).store_err()?.map(|v| BlockHash::from(v.value().0)))
    }

    fn rollback_chain(&self, to_block: BlockNumber) -> StoreResult<()> {
        if self.anchor_guarded_rollback {
            self.rewind_validated_chain(to_block)
        } else {
            self.truncate_chain(to_block)
        }
    }

    fn reset_to_anchor(&self, anchor: &BlockMeta) -> StoreResult<()> {
        let write_txn = self.database.begin_write().store_err()?;
        {
            let mut anchor_table = write_txn.open_table(ANCHOR_BLOCK).store_err()?;
            anchor_table.insert("anchor", block_meta_to_tuple(anchor)).store_err()?;

            let mut chain = write_txn.open_table(CANONICAL_CHAIN).store_err()?;
            chain.retain(|_, _| false).store_err()?;
            insert_chain_row(&mut chain, anchor)?;
        }
        write_txn.commit().store_err()?;
        Ok(())
    }
}

impl DivergenceLookups for RedbStore {
    fn get_hash(&self, block_number: BlockNumber) -> StoreResult<Option<BlockHash>> {
        ChainStore::get_block_hash(self, block_number)
    }

    fn get_earliest(&self) -> StoreResult<Option<(BlockNumber, BlockHash)>> {
        let read_txn = self.database.begin_read().store_err()?;
        let Some(chain) = open_read_table(&read_txn, CANONICAL_CHAIN)? else {
            return Ok(None);
        };
        Ok(chain.first().store_err()?.map(|(k, v)| (k.value(), BlockHash::from(v.value().0))))
    }
}

/// Opens a table in a read transaction, treating a not-yet-created table as empty — redb only
/// materializes a table on its first write-transaction open, so a freshly created database
/// legitimately lacks the tables its readers ask about.
fn open_read_table<K: redb::Key + 'static, V: redb::Value + 'static>(
    read_txn: &redb::ReadTransaction,
    table: redb::TableDefinition<'_, K, V>,
) -> StoreResult<Option<redb::ReadOnlyTable<K, V>>> {
    match read_txn.open_table(table) {
        Ok(table) => Ok(Some(table)),
        Err(redb::TableError::TableDoesNotExist(_)) => Ok(None),
        Err(e) => Err(e).store_err(),
    }
}

/// The canonical tip as `read_txn` sees it.
fn canonical_tip_in(read_txn: &redb::ReadTransaction) -> StoreResult<Option<BlockMeta>> {
    let Some(chain) = open_read_table(read_txn, CANONICAL_CHAIN)? else {
        return Ok(None);
    };
    Ok(chain.last().store_err()?.map(|(k, v)| {
        let (hash, state_root, withdrawals_root) = v.value();
        BlockMeta {
            block_number: k.value(),
            block_hash: BlockHash::from(hash),
            post_state_root: B256::from(state_root),
            post_withdrawals_root: B256::from(withdrawals_root),
        }
    }))
}

/// The anchor as `read_txn` sees it.
fn anchor_in(read_txn: &redb::ReadTransaction) -> StoreResult<Option<BlockMeta>> {
    let Some(table) = open_read_table(read_txn, ANCHOR_BLOCK)? else {
        return Ok(None);
    };
    anchor_row(&table)
}

/// `ANCHOR_BLOCK` value tuple: `(block_number, block_hash, post_state_root,
/// post_withdrawals_root)`.
type AnchorRow = (u64, [u8; 32], [u8; 32], [u8; 32]);

/// The anchor row of an `ANCHOR_BLOCK` table, opened by a read or a write transaction alike.
fn anchor_row(
    table: &impl ReadableTable<&'static str, AnchorRow>,
) -> StoreResult<Option<BlockMeta>> {
    Ok(table.get("anchor").store_err()?.map(|v| block_meta_from_tuple(v.value())))
}

/// `CANONICAL_CHAIN` value tuple: `(block_hash, post_state_root, post_withdrawals_root)`.
type ChainRow = ([u8; 32], [u8; 32], [u8; 32]);

/// Inserts `meta` as a `CANONICAL_CHAIN` row.
fn insert_chain_row(
    chain: &mut redb::Table<'_, u64, ChainRow>,
    meta: &BlockMeta,
) -> StoreResult<()> {
    chain
        .insert(
            meta.block_number,
            (meta.block_hash.0, meta.post_state_root.0, meta.post_withdrawals_root.0),
        )
        .store_err()?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use alloy_primitives::{Bytes, b256, keccak256};

    use super::*;
    use crate::serialize::BINCODE_LZ4_MARKER;

    fn temp_unbounded() -> (tempfile::TempDir, RedbStore) {
        let dir = tempfile::tempdir().unwrap();
        let store = RedbStore::open_unbounded(dir.path().join("test.redb")).unwrap();
        (dir, store)
    }

    fn temp_validated(max_chain_length: u64) -> (tempfile::TempDir, RedbStore) {
        let dir = tempfile::tempdir().unwrap();
        let store =
            RedbStore::open_validated(dir.path().join("test.redb"), max_chain_length).unwrap();
        (dir, store)
    }

    fn meta(number: u64) -> BlockMeta {
        let byte = number as u8;
        BlockMeta {
            block_number: number,
            block_hash: BlockHash::from([byte; 32]),
            post_state_root: B256::from([byte.wrapping_add(100); 32]),
            post_withdrawals_root: B256::from([byte.wrapping_add(200); 32]),
        }
    }

    #[test]
    fn reset_to_anchor_clears_chain_and_installs_anchor() {
        let (_dir, db) = temp_unbounded();

        db.advance_chain(&[meta(10), meta(11), meta(12)]).unwrap();
        db.reset_to_anchor(&meta(5)).unwrap();

        let new_anchor = meta(42);
        db.reset_to_anchor(&new_anchor).unwrap();

        assert_eq!(db.get_anchor().unwrap().as_ref(), Some(&new_anchor));
        assert_eq!(db.get_canonical_tip().unwrap().as_ref(), Some(&new_anchor));
        assert_eq!(db.get_earliest().unwrap(), Some((42, new_anchor.block_hash)));
        for removed in [5u64, 10, 11, 12] {
            assert_eq!(db.get_block_hash(removed).unwrap(), None, "stale block {removed}");
        }
    }

    #[test]
    fn advance_chain_inserts_and_enforces_max_len() {
        let (_dir, db) = temp_validated(3);

        let blocks: Vec<_> = (1..=5).map(meta).collect();
        db.advance_chain(&blocks[..3]).unwrap();
        assert_eq!(db.get_canonical_tip().unwrap().unwrap().block_number, 3);
        assert_eq!(db.get_earliest().unwrap(), Some((1, blocks[0].block_hash)));
        assert_eq!(db.get_block_hash(2).unwrap(), Some(blocks[1].block_hash));

        db.advance_chain(&[]).unwrap();
        assert_eq!(db.get_canonical_tip().unwrap().unwrap().block_number, 3);

        db.advance_chain(&[meta(4), meta(5)]).unwrap();
        assert_eq!(db.get_earliest().unwrap().unwrap().0, 3);
        assert_eq!(db.get_canonical_tip().unwrap().unwrap().block_number, 5);
        assert_eq!(db.get_block_hash(1).unwrap(), None);
        assert_eq!(db.get_block_hash(2).unwrap(), None);
    }

    #[test]
    fn rollback_chain_removes_blocks_above_threshold() {
        let (_dir, db) = temp_unbounded();
        db.advance_chain(&(1..=5).map(meta).collect::<Vec<_>>()).unwrap();

        db.rollback_chain(3).unwrap();

        // `to_block` itself is retained; strictly higher numbers are dropped.
        assert_eq!(db.get_canonical_tip().unwrap().unwrap().block_number, 3);
        assert!(db.get_block_hash(3).unwrap().is_some());
        assert_eq!(db.get_block_hash(4).unwrap(), None);
        assert_eq!(db.get_block_hash(5).unwrap(), None);
    }

    /// The validated chain reads both ends from one snapshot, and a chain whose only row is its
    /// anchor has nothing validated yet.
    #[test]
    fn validated_chain_reports_the_tip_only_above_the_anchor() {
        let (_dir, db) = temp_unbounded();
        assert_eq!(db.validated_chain().unwrap(), ValidatedChain::default());

        // A chain with no anchor reports no validated block either.
        db.advance_chain(&[meta(3)]).unwrap();
        assert_eq!(db.validated_chain().unwrap(), ValidatedChain::default());

        db.reset_to_anchor(&meta(5)).unwrap();
        assert_eq!(
            db.validated_chain().unwrap(),
            ValidatedChain { anchor: Some(meta(5)), validated: None }
        );

        db.advance_chain(&[meta(6), meta(7)]).unwrap();
        assert_eq!(
            db.validated_chain().unwrap(),
            ValidatedChain { anchor: Some(meta(5)), validated: Some(meta(7)) }
        );
    }

    /// A rewind inside the retained chain keeps the target as the validated tip, and a rewind to
    /// the anchor leaves nothing validated, restoring the anchor's row if retention pruned it.
    #[test]
    fn rewind_keeps_the_anchor_and_restores_its_pruned_row() {
        let (_dir, db) = temp_validated(3);
        db.reset_to_anchor(&meta(5)).unwrap();
        db.advance_chain(&[meta(6), meta(7)]).unwrap();

        db.rollback_chain(6).unwrap();
        assert_eq!(db.validated_chain().unwrap().validated, Some(meta(6)));
        assert_eq!(db.get_block_hash(7).unwrap(), None);

        // Prune the anchor's row (and more) away, as retention does on a long-running chain.
        db.advance_chain(&(7..=10).map(meta).collect::<Vec<_>>()).unwrap();
        assert_eq!(db.get_earliest().unwrap().unwrap().0, 8);

        db.rollback_chain(5).unwrap();
        assert_eq!(
            db.validated_chain().unwrap(),
            ValidatedChain { anchor: Some(meta(5)), validated: None }
        );
        assert_eq!(db.get_canonical_tip().unwrap(), Some(meta(5)));
        assert_eq!(db.get_earliest().unwrap(), Some((5, meta(5).block_hash)));
    }

    /// A target with no row to rewind to is refused and leaves the chain as it was.
    #[test]
    fn rewind_refuses_a_target_without_a_row() {
        let (_dir, db) = temp_validated(3);
        assert!(matches!(db.rollback_chain(3), Err(StoreError::Corrupt(_))));

        db.reset_to_anchor(&meta(5)).unwrap();
        db.advance_chain(&(6..=12).map(meta).collect::<Vec<_>>()).unwrap();
        let before = db.validated_chain().unwrap();

        for target in [4, 7] {
            let err = db.rollback_chain(target).unwrap_err();
            assert!(matches!(err, StoreError::Corrupt(_)), "{target}: {err}");
        }
        assert_eq!(db.validated_chain().unwrap(), before, "a refused rewind writes nothing");
        assert_eq!(db.get_earliest().unwrap().unwrap().0, 10);
    }

    /// Keyed the same way the write path verifies: `Bytecode::hash_slow()`.
    fn contract_entry(code: &'static [u8]) -> (B256, Bytecode) {
        let bytecode = Bytecode::new_raw(Bytes::from_static(code));
        (bytecode.hash_slow(), bytecode)
    }

    #[test]
    fn contracts_roundtrip_and_missing_report() {
        let (_dir, db) = temp_unbounded();

        let a = contract_entry(&[0x60]);
        let b = contract_entry(&[0x61]);
        let missing_hash = B256::from([3u8; 32]);

        db.add_contracts(&[]).unwrap();
        db.add_contracts(&[a.clone(), b.clone()]).unwrap();

        let (found, missing) = db.get_contracts(&[a.0, b.0, missing_hash]).unwrap();
        assert_eq!(missing, vec![missing_hash]);
        assert_eq!(found.len(), 2);
        assert_eq!(found[&a.0].bytes_slice(), a.1.bytes_slice());
        assert_eq!(found[&b.0].bytes_slice(), b.1.bytes_slice());
    }

    /// Inserts a raw pre-encoded row into CONTRACTS, bypassing `add_contracts` — stands in for a
    /// row written by an older binary (or corrupted on disk).
    fn insert_raw_contract_row(db: &RedbStore, key: B256, row: Vec<u8>) {
        let write_txn = db.begin_write().unwrap();
        {
            let mut table = write_txn.open_table(CONTRACTS).unwrap();
            table.insert(key.0, row).unwrap();
        }
        write_txn.commit().unwrap();
    }

    /// Wraps raw bincode bytes into the stored row format (marker byte + lz4), exactly as
    /// `encode_to_vec` would, without re-encoding the payload.
    fn to_stored_row(bincode_bytes: &[u8]) -> Vec<u8> {
        let mut row = vec![BINCODE_LZ4_MARKER];
        row.extend(lz4_flex::compress_prepend_size(bincode_bytes));
        row
    }

    // The two fixtures below are `bincode::serde::encode_to_vec(&Bytecode::new_raw(code),
    // bincode::config::standard())` captured under revm-bytecode 6.2.2 (revm 27.x), whose
    // derived serde enum was ordered `Eip7702 = 0, LegacyAnalyzed = 1`. revm-bytecode 11.x
    // serializes through `BytecodeSerde`, ordered `LegacyAnalyzed = 0, Eip7702 = 1`, so
    // rows persisted by pre-upgrade binaries carry the wrong variant tag today.

    /// revm-bytecode 6.2.2 encoding of `Bytecode::new_raw(&[0x60, 0x80, 0x60, 0x40, 0x52])`.
    /// Under 11.x its `0x01` tag selects `Eip7702`, whose 20-byte address read fails against
    /// the 6-byte (stop-padded) bytecode field: the typical decode-failure shape.
    const REVM6_ROW_TYPICAL: &[u8] = &[
        0x01, 0x06, 0x60, 0x80, 0x60, 0x40, 0x52, 0x00, 0x05, 0x13, 0x62, 0x69, 0x74, 0x76, 0x65,
        0x63, 0x3a, 0x3a, 0x6f, 0x72, 0x64, 0x65, 0x72, 0x3a, 0x3a, 0x4c, 0x73, 0x62, 0x30, 0x08,
        0x00, 0x05, 0x01, 0x00,
    ];
    const REVM6_ROW_TYPICAL_CODE: &[u8] = &[0x60, 0x80, 0x60, 0x40, 0x52];

    /// revm-bytecode 6.2.2 encoding of `Bytecode::new_raw(&[0x5f; 19])`. The 19-byte code is
    /// stop-padded to a 20-byte field, so under 11.x it decodes *successfully* into an
    /// `Eip7702` delegation to a garbage address — only the hash re-check catches it.
    const REVM6_ROW_MISDECODES: &[u8] = &[
        0x01, 0x14, 0x5f, 0x5f, 0x5f, 0x5f, 0x5f, 0x5f, 0x5f, 0x5f, 0x5f, 0x5f, 0x5f, 0x5f, 0x5f,
        0x5f, 0x5f, 0x5f, 0x5f, 0x5f, 0x5f, 0x00, 0x13, 0x13, 0x62, 0x69, 0x74, 0x76, 0x65, 0x63,
        0x3a, 0x3a, 0x6f, 0x72, 0x64, 0x65, 0x72, 0x3a, 0x3a, 0x4c, 0x73, 0x62, 0x30, 0x08, 0x00,
        0x13, 0x03, 0x00, 0x00, 0x00,
    ];
    const REVM6_ROW_MISDECODES_CODE: &[u8] = &[0x5f; 19];

    #[test]
    fn stale_revm6_contract_row_is_a_miss_not_an_error() {
        let (_dir, db) = temp_unbounded();

        let hash = keccak256(REVM6_ROW_TYPICAL_CODE);
        assert_eq!(hash, b256!("1c3374235d773b2189aed115aa13143020fcdbbe86e38f358cf3e4771b2f0244"));
        let row = to_stored_row(REVM6_ROW_TYPICAL);
        assert!(
            decode_from_slice::<Bytecode>(&row).is_err(),
            "fixture must fail to decode under the current Bytecode serde layout",
        );
        insert_raw_contract_row(&db, hash, row);

        let (found, missing) = db.get_contracts(&[hash]).unwrap();
        assert!(found.is_empty());
        assert_eq!(missing, vec![hash], "stale row must surface as a miss, not an error");

        // The caller's miss handling re-fetches and writes back; the row then heals.
        let refetched = Bytecode::new_raw(Bytes::from_static(REVM6_ROW_TYPICAL_CODE));
        db.add_contracts(&[(hash, refetched.clone())]).unwrap();
        let (found, missing) = db.get_contracts(&[hash]).unwrap();
        assert!(missing.is_empty());
        assert_eq!(found[&hash].bytes_slice(), refetched.bytes_slice());
    }

    #[test]
    fn stale_revm6_contract_row_misdecoding_as_eip7702_is_a_miss() {
        let (_dir, db) = temp_unbounded();

        let hash = keccak256(REVM6_ROW_MISDECODES_CODE);
        let row = to_stored_row(REVM6_ROW_MISDECODES);
        let misdecoded = decode_from_slice::<Bytecode>(&row)
            .expect("fixture must silently decode under the current Bytecode serde layout");
        assert_ne!(misdecoded.hash_slow(), hash);
        insert_raw_contract_row(&db, hash, row);

        let (found, missing) = db.get_contracts(&[hash]).unwrap();
        assert!(found.is_empty());
        assert_eq!(missing, vec![hash], "mis-decoded row must surface as a miss");
    }

    #[test]
    fn hash_mismatched_contract_row_is_a_miss() {
        let (_dir, db) = temp_unbounded();

        let wrong_key = B256::from([7u8; 32]);
        let bytecode = Bytecode::new_raw(Bytes::from_static(&[0x60, 0x00]));
        insert_raw_contract_row(&db, wrong_key, encode_to_vec(&bytecode).unwrap());

        let (found, missing) = db.get_contracts(&[wrong_key]).unwrap();
        assert!(found.is_empty());
        assert_eq!(missing, vec![wrong_key]);
    }
}
