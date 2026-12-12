//! Shared redb persistence core ([`RedbStore`]) owning `ANCHOR_BLOCK`, `CANONICAL_CHAIN`, and
//! `CONTRACTS`.
use std::path::Path;

use alloy_primitives::{B256, BlockHash, BlockNumber, map::HashMap};
use redb::{Database, ReadableDatabase, ReadableTable, ReadableTableMetadata, TableDefinition};
use revm::state::Bytecode;
use stateless_core::{
    DivergenceLookups,
    db::{
        BlockMeta, ChainStore, ContractLookup, ContractStore, StoreError, StoreResult,
        StoreResultExt,
    },
};
use tracing::warn;

use crate::serialize::{decode_from_slice, encode_to_vec};
pub const DEFAULT_MAX_CHAIN_LENGTH: u64 = 1000;
const ANCHOR_BLOCK: TableDefinition<&str, AnchorRow> = TableDefinition::new("anchor_block");
const CANONICAL_CHAIN: TableDefinition<u64, ChainRow> = TableDefinition::new("canonical_chain");
const CONTRACTS: TableDefinition<[u8; 32], Vec<u8>> = TableDefinition::new("contracts");
type AnchorRow = (u64, [u8; 32], [u8; 32], [u8; 32]);
type ChainRow = ([u8; 32], [u8; 32], [u8; 32]);
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ValidatedChain {
    pub anchor: Option<BlockMeta>,
    pub validated: Option<BlockMeta>,
}
enum ChainPolicy {
    Validated { max_chain_length: u64 },
    Unbounded,
}
pub struct RedbStore {
    database: Database,
    policy: ChainPolicy,
}
impl RedbStore {
    pub fn open_validated(path: impl AsRef<Path>, max_chain_length: u64) -> StoreResult<Self> {
        Self::open(path, ChainPolicy::Validated { max_chain_length })
    }
    pub fn open_unbounded(path: impl AsRef<Path>) -> StoreResult<Self> {
        Self::open(path, ChainPolicy::Unbounded)
    }
    fn open(path: impl AsRef<Path>, policy: ChainPolicy) -> StoreResult<Self> {
        let database = Database::create(path).store_err()?;
        let tx = database.begin_write().store_err()?;
        {
            let _ = (
                tx.open_table(ANCHOR_BLOCK).store_err()?,
                tx.open_table(CANONICAL_CHAIN).store_err()?,
                tx.open_table(CONTRACTS).store_err()?,
            );
        }
        tx.commit().store_err()?;
        Ok(Self { database, policy })
    }
    pub fn begin_read(&self) -> StoreResult<redb::ReadTransaction> {
        self.database.begin_read().store_err()
    }
    pub fn begin_write(&self) -> StoreResult<redb::WriteTransaction> {
        self.database.begin_write().store_err()
    }
    pub fn validated_chain(&self) -> StoreResult<ValidatedChain> {
        let tx = self.begin_read()?;
        let anchor = anchor_in(&tx)?;
        let validated = canonical_tip_in(&tx)?
            .filter(|tip| anchor.as_ref().is_some_and(|a| tip.block_number > a.block_number));
        Ok(ValidatedChain { anchor, validated })
    }
    pub fn prune_canonical_chain_below(
        tx: &redb::WriteTransaction,
        before: BlockNumber,
    ) -> StoreResult<()> {
        tx.open_table(CANONICAL_CHAIN).store_err()?.retain_in(..before, |_, _| false).store_err()
    }
    fn rewind_validated_chain(&self, to: BlockNumber) -> StoreResult<()> {
        let tx = self.begin_write()?;
        {
            let anchor =
                anchor_row(&tx.open_table(ANCHOR_BLOCK).store_err()?)?.ok_or_else(|| {
                    StoreError::Corrupt(format!("cannot rewind to block {to}: no anchor is set"))
                })?;
            if to < anchor.block_number {
                return Err(StoreError::Corrupt(format!(
                    "cannot rewind to block {to}: it is below the anchor {}",
                    anchor.block_number
                )));
            }
            let mut chain = tx.open_table(CANONICAL_CHAIN).store_err()?;
            chain.retain_in((to + 1).., |_, _| false).store_err()?;
            if chain.get(to).store_err()?.is_none() {
                if to != anchor.block_number {
                    return Err(StoreError::Corrupt(format!(
                        "cannot rewind to block {to}: above anchor {} but below retained canonical chain",
                        anchor.block_number
                    )));
                }
                insert_chain_row(&mut chain, &anchor)?;
            }
        }
        tx.commit().store_err()?;
        Ok(())
    }
    fn truncate_chain(&self, to: BlockNumber) -> StoreResult<()> {
        let tx = self.begin_write()?;
        tx.open_table(CANONICAL_CHAIN)
            .store_err()?
            .retain_in((to + 1).., |_, _| false)
            .store_err()?;
        tx.commit().store_err()?;
        Ok(())
    }
}
impl ContractStore for RedbStore {
    fn get_contracts(&self, hashes: &[B256]) -> StoreResult<ContractLookup> {
        let tx = self.begin_read()?;
        let Some(tbl) = open_read_table(&tx, CONTRACTS)? else {
            return Ok((HashMap::default(), hashes.to_vec()));
        };
        let (mut found, mut missing) = (HashMap::default(), Vec::new());
        for &h in hashes {
            let Some(data) = tbl.get(h.0).store_err()? else {
                missing.push(h);
                continue;
            };
            match decode_from_slice::<Bytecode>(data.value().as_slice()) {
                Ok(bc) if bc.hash_slow() == h => {
                    found.insert(h, bc);
                }
                Ok(_) => {
                    warn!(code_hash = %h, "stored contract hash mismatch; treating as miss");
                    missing.push(h);
                }
                Err(error) => {
                    warn!(code_hash = %h, %error, "stored contract decode failed; treating as miss");
                    missing.push(h);
                }
            }
        }
        Ok((found, missing))
    }
    fn add_contracts(&self, codes: &[(B256, Bytecode)]) -> StoreResult<()> {
        if codes.is_empty() {
            return Ok(());
        }
        let tx = self.begin_write()?;
        {
            let mut tbl = tx.open_table(CONTRACTS).store_err()?;
            for (h, bc) in codes {
                debug_assert_eq!(bc.hash_slow(), *h);
                tbl.insert(h.0, encode_to_vec(bc)?).store_err()?;
            }
        }
        tx.commit().store_err()?;
        Ok(())
    }
}
impl ChainStore for RedbStore {
    fn get_canonical_tip(&self) -> StoreResult<Option<BlockMeta>> {
        canonical_tip_in(&self.begin_read()?)
    }
    fn get_anchor(&self) -> StoreResult<Option<BlockMeta>> {
        anchor_in(&self.begin_read()?)
    }
    fn advance_chain(&self, blocks: &[BlockMeta]) -> StoreResult<()> {
        if blocks.is_empty() {
            return Ok(());
        }
        let tx = self.begin_write()?;
        {
            let mut chain = tx.open_table(CANONICAL_CHAIN).store_err()?;
            for b in blocks {
                insert_chain_row(&mut chain, b)?;
            }
            if let ChainPolicy::Validated { max_chain_length } = self.policy {
                let len = chain.len().store_err()?;
                if len > max_chain_length {
                    let drop_keys: Vec<u64> = chain
                        .iter()
                        .store_err()?
                        .take((len - max_chain_length) as usize)
                        .map(|r| r.map(|(k, _)| k.value()))
                        .collect::<std::result::Result<_, _>>()
                        .store_err()?;
                    for n in drop_keys {
                        chain.remove(n).store_err()?;
                    }
                }
            }
        }
        tx.commit().store_err()?;
        Ok(())
    }
    fn get_block_hash(&self, n: BlockNumber) -> StoreResult<Option<BlockHash>> {
        let tx = self.begin_read()?;
        let Some(chain) = open_read_table(&tx, CANONICAL_CHAIN)? else { return Ok(None) };
        Ok(chain.get(n).store_err()?.map(|v| BlockHash::from(v.value().0)))
    }
    fn rollback_chain(&self, to: BlockNumber) -> StoreResult<()> {
        match self.policy {
            ChainPolicy::Validated { .. } => self.rewind_validated_chain(to),
            ChainPolicy::Unbounded => self.truncate_chain(to),
        }
    }
    fn reset_to_anchor(&self, a: &BlockMeta) -> StoreResult<()> {
        let tx = self.begin_write()?;
        {
            tx.open_table(ANCHOR_BLOCK)
                .store_err()?
                .insert(
                    "anchor",
                    (
                        a.block_number,
                        a.block_hash.0,
                        a.post_state_root.0,
                        a.post_withdrawals_root.0,
                    ),
                )
                .store_err()?;
            let mut chain = tx.open_table(CANONICAL_CHAIN).store_err()?;
            chain.retain(|_, _| false).store_err()?;
            insert_chain_row(&mut chain, a)?;
        }
        tx.commit().store_err()?;
        Ok(())
    }
}
impl DivergenceLookups for RedbStore {
    fn get_hash(&self, n: BlockNumber) -> StoreResult<Option<BlockHash>> {
        ChainStore::get_block_hash(self, n)
    }
    fn get_earliest(&self) -> StoreResult<Option<(BlockNumber, BlockHash)>> {
        let tx = self.begin_read()?;
        let Some(chain) = open_read_table(&tx, CANONICAL_CHAIN)? else { return Ok(None) };
        Ok(chain.first().store_err()?.map(|(k, v)| (k.value(), BlockHash::from(v.value().0))))
    }
}
fn open_read_table<K: redb::Key + 'static, V: redb::Value + 'static>(
    tx: &redb::ReadTransaction,
    table: TableDefinition<'_, K, V>,
) -> StoreResult<Option<redb::ReadOnlyTable<K, V>>> {
    match tx.open_table(table) {
        Ok(t) => Ok(Some(t)),
        Err(redb::TableError::TableDoesNotExist(_)) => Ok(None),
        Err(e) => Err(e).store_err(),
    }
}
fn meta_from_row(n: u64, (h, sr, wr): ChainRow) -> BlockMeta {
    BlockMeta {
        block_number: n,
        block_hash: BlockHash::from(h),
        post_state_root: B256::from(sr),
        post_withdrawals_root: B256::from(wr),
    }
}
fn canonical_tip_in(tx: &redb::ReadTransaction) -> StoreResult<Option<BlockMeta>> {
    let Some(chain) = open_read_table(tx, CANONICAL_CHAIN)? else { return Ok(None) };
    Ok(chain.last().store_err()?.map(|(k, v)| meta_from_row(k.value(), v.value())))
}
fn anchor_in(tx: &redb::ReadTransaction) -> StoreResult<Option<BlockMeta>> {
    let Some(t) = open_read_table(tx, ANCHOR_BLOCK)? else { return Ok(None) };
    anchor_row(&t)
}
fn anchor_row(t: &impl ReadableTable<&'static str, AnchorRow>) -> StoreResult<Option<BlockMeta>> {
    Ok(t.get("anchor").store_err()?.map(|v| {
        let (n, h, sr, wr) = v.value();
        meta_from_row(n, (h, sr, wr))
    }))
}
fn insert_chain_row(chain: &mut redb::Table<'_, u64, ChainRow>, m: &BlockMeta) -> StoreResult<()> {
    chain
        .insert(m.block_number, (m.block_hash.0, m.post_state_root.0, m.post_withdrawals_root.0))
        .store_err()?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use alloy_primitives::{Bytes, b256, keccak256};

    use super::*;
    use crate::serialize::BINCODE_LZ4_MARKER;
    fn meta(n: u64) -> BlockMeta {
        let b = n as u8;
        BlockMeta {
            block_number: n,
            block_hash: BlockHash::from([b; 32]),
            post_state_root: B256::from([b.wrapping_add(100); 32]),
            post_withdrawals_root: B256::from([b.wrapping_add(200); 32]),
        }
    }
    fn insert_raw(db: &RedbStore, key: B256, row: Vec<u8>) {
        let tx = db.begin_write().unwrap();
        tx.open_table(CONTRACTS).unwrap().insert(key.0, row).unwrap();
        tx.commit().unwrap();
    }
    fn stored_row(bincode_bytes: &[u8]) -> Vec<u8> {
        let mut r = vec![BINCODE_LZ4_MARKER];
        r.extend(lz4_flex::compress_prepend_size(bincode_bytes));
        r
    }
    #[test]
    fn chain_advance_reset_rollback_and_validated_rewind() {
        let dir = tempfile::tempdir().unwrap();
        let db = RedbStore::open_unbounded(dir.path().join("u.redb")).unwrap();
        assert_eq!(db.validated_chain().unwrap(), ValidatedChain::default());
        db.advance_chain(&[meta(10), meta(11), meta(12)]).unwrap();
        assert_eq!(db.validated_chain().unwrap(), ValidatedChain::default());
        db.reset_to_anchor(&meta(42)).unwrap();
        assert_eq!(
            db.validated_chain().unwrap(),
            ValidatedChain { anchor: Some(meta(42)), validated: None }
        );
        assert_eq!(
            (db.get_earliest().unwrap(), db.get_block_hash(10).unwrap()),
            (Some((42, meta(42).block_hash)), None)
        );
        db.advance_chain(&[meta(43), meta(44)]).unwrap();
        assert_eq!(db.validated_chain().unwrap().validated, Some(meta(44)));
        db.rollback_chain(43).unwrap();
        assert_eq!(
            (db.get_canonical_tip().unwrap(), db.get_block_hash(44).unwrap()),
            (Some(meta(43)), None)
        );
        let vdb = RedbStore::open_validated(dir.path().join("v.redb"), 3).unwrap();
        assert!(matches!(vdb.rollback_chain(3), Err(StoreError::Corrupt(_))));
        vdb.reset_to_anchor(&meta(5)).unwrap();
        vdb.advance_chain(&[]).unwrap();
        vdb.advance_chain(&(6..=10).map(meta).collect::<Vec<_>>()).unwrap();
        assert_eq!(vdb.get_earliest().unwrap().unwrap().0, 8);
        let before = vdb.validated_chain().unwrap();
        for bad in [4, 7] {
            assert!(matches!(vdb.rollback_chain(bad), Err(StoreError::Corrupt(_))));
        }
        assert_eq!(vdb.validated_chain().unwrap(), before);
        vdb.rollback_chain(5).unwrap();
        assert_eq!(
            (vdb.validated_chain().unwrap(), vdb.get_earliest().unwrap()),
            (
                ValidatedChain { anchor: Some(meta(5)), validated: None },
                Some((5, meta(5).block_hash))
            )
        );
    }
    #[test]
    fn contracts_roundtrip_and_self_healing_stale_rows() {
        let dir = tempfile::tempdir().unwrap();
        let db = RedbStore::open_unbounded(dir.path().join("c.redb")).unwrap();
        let mk = |b: &'static [u8]| {
            let c = Bytecode::new_raw(Bytes::from_static(b));
            (c.hash_slow(), c)
        };
        let (a, b, miss) = (mk(&[0x60]), mk(&[0x61]), B256::from([3u8; 32]));
        db.add_contracts(&[]).unwrap();
        db.add_contracts(&[a.clone(), b.clone()]).unwrap();
        let (found, missing) = db.get_contracts(&[a.0, b.0, miss]).unwrap();
        assert_eq!((found.len(), missing), (2, vec![miss]));
        const REVM6_FAIL: &[u8] = &[
            0x01, 0x06, 0x60, 0x80, 0x60, 0x40, 0x52, 0x00, 0x05, 0x13, 0x62, 0x69, 0x74, 0x76,
            0x65, 0x63, 0x3a, 0x3a, 0x6f, 0x72, 0x64, 0x65, 0x72, 0x3a, 0x3a, 0x4c, 0x73, 0x62,
            0x30, 0x08, 0x00, 0x05, 0x01, 0x00,
        ];
        const REVM6_FAIL_CODE: &[u8] = &[0x60, 0x80, 0x60, 0x40, 0x52];
        const REVM6_MIS: &[u8] = &[
            0x01, 0x14, 0x5f, 0x5f, 0x5f, 0x5f, 0x5f, 0x5f, 0x5f, 0x5f, 0x5f, 0x5f, 0x5f, 0x5f,
            0x5f, 0x5f, 0x5f, 0x5f, 0x5f, 0x5f, 0x5f, 0x00, 0x13, 0x13, 0x62, 0x69, 0x74, 0x76,
            0x65, 0x63, 0x3a, 0x3a, 0x6f, 0x72, 0x64, 0x65, 0x72, 0x3a, 0x3a, 0x4c, 0x73, 0x62,
            0x30, 0x08, 0x00, 0x13, 0x03, 0x00, 0x00, 0x00,
        ];
        let h1 = keccak256(REVM6_FAIL_CODE);
        assert_eq!(h1, b256!("1c3374235d773b2189aed115aa13143020fcdbbe86e38f358cf3e4771b2f0244"));
        insert_raw(&db, h1, stored_row(REVM6_FAIL));
        assert_eq!(db.get_contracts(&[h1]).unwrap().1, vec![h1]);
        db.add_contracts(&[(h1, Bytecode::new_raw(Bytes::from_static(REVM6_FAIL_CODE)))]).unwrap();
        assert!(db.get_contracts(&[h1]).unwrap().1.is_empty());
        let h2 = keccak256([0x5f; 19]);
        insert_raw(&db, h2, stored_row(REVM6_MIS));
        assert_eq!(db.get_contracts(&[h2]).unwrap().1, vec![h2]);
        let wk = B256::from([7u8; 32]);
        insert_raw(&db, wk, encode_to_vec(&mk(&[0x60, 0x00]).1).unwrap());
        assert_eq!(db.get_contracts(&[wk]).unwrap().1, vec![wk]);
    }
}
