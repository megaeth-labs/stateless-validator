//! redb-backed pattern store namespaced by `binary_id` and the coverage universe stamp.
use std::{
    collections::{BTreeMap, HashMap},
    hash::Hasher,
    path::Path,
    sync::atomic::{AtomicU64, Ordering},
};

use alloy_primitives::B256;
use eyre::{Result, ensure};
use redb::{
    Database, Durability, ReadOnlyDatabase, ReadableDatabase, ReadableTable, TableDefinition,
};
use rustc_hash::FxHashMap;
use serde::{Deserialize, Serialize};

use crate::bitset::BitSet;
const META: TableDefinition<&str, &[u8]> = TableDefinition::new("meta");
const COUNTERS: TableDefinition<u64, u32> = TableDefinition::new("counters");
const PATTERNS: TableDefinition<u64, &[u8]> = TableDefinition::new("patterns");
const BLOCKS: TableDefinition<u64, &[u8]> = TableDefinition::new("blocks");
const BINCODE: bincode::config::Configuration = bincode::config::standard();
const SCHEMA_VERSION: u32 = 2;
const OLDEST_READABLE_SCHEMA: u32 = 1;
const COMMITS_PER_FLUSH: u64 = 64;
const PROBE_STEP: u64 = 0x9E37_79B9_7F4A_7C15;
pub const BINARY_ID: &str = env!("COVERAGE_BINARY_ID");
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PatternRecord {
    pub bitmap: BitSet,
    pub bits: u64,
    pub first_block: u64,
    pub last_block: u64,
    pub hit_count: u64,
    pub representative: u64,
    pub representative_elapsed_ms: u64,
}
impl PatternRecord {
    pub fn first_seen(bitmap: BitSet, block: u64, elapsed_ms: u64) -> Self {
        Self {
            bits: bitmap.count_ones(),
            bitmap,
            first_block: block,
            last_block: block,
            hit_count: 1,
            representative: block,
            representative_elapsed_ms: elapsed_ms,
        }
    }
    pub fn absorb_hit(&mut self, block: u64, elapsed_ms: u64) {
        self.hit_count += 1;
        self.first_block = self.first_block.min(block);
        self.last_block = self.last_block.max(block);
        if elapsed_ms < self.representative_elapsed_ms {
            (self.representative, self.representative_elapsed_ms) = (block, elapsed_ms);
        }
    }
    pub fn dominates(&self, other: &Self) -> bool {
        self.bits > other.bits && other.bitmap.is_subset_of(&self.bitmap)
    }
}
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum BlockStatus {
    Ok,
    Divergent,
    Error,
}
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BlockRecord {
    pub hash: B256,
    pub status: BlockStatus,
    pub pattern_key: Option<u64>,
    pub gas_used: u64,
    pub tx_count: u64,
    pub elapsed_ms: u64,
    pub error: Option<String>,
}
pub struct PendingCommit {
    pub block: u64,
    pub record: BlockRecord,
    pub new_counters: Vec<(u64, u32)>,
    pub pattern_key: Option<u64>,
}
pub struct Store<D = Database> {
    db: D,
    commits: AtomicU64,
}
impl Store {
    pub fn open(path: &Path, binary_id: &str, universe: &str) -> Result<Self> {
        let db = Database::create(path)?;
        let txn = db.begin_write()?;
        {
            let mut meta = txn.open_table(META)?;
            match read_meta(&meta, "binary_id")? {
                Some(existing) => {
                    check_binary_id(path, &existing, binary_id)?;
                    check_schema(&meta, path, SCHEMA_VERSION)?;
                }
                None => {
                    meta.insert("binary_id", binary_id.as_bytes())?;
                    meta.insert("schema_version", SCHEMA_VERSION.to_le_bytes().as_slice())?;
                }
            }
            match read_meta(&meta, "universe")? {
                Some(e) => ensure!(
                    e == universe,
                    "store {} holds counter universe {e:?}, this run produces {universe:?}",
                    path.display()
                ),
                None => meta.insert("universe", universe.as_bytes()).map(drop)?,
            }
            let _ = (txn.open_table(COUNTERS)?, txn.open_table(PATTERNS)?, txn.open_table(BLOCKS)?);
        }
        txn.commit()?;
        Ok(Self { db, commits: AtomicU64::new(0) })
    }
    pub fn commit_batch(
        &self,
        batch: &[PendingCommit],
        patterns: &FxHashMap<u64, PatternRecord>,
    ) -> Result<()> {
        if batch.is_empty() {
            return Ok(());
        }
        let mut txn = self.db.begin_write()?;
        let n = batch.len() as u64;
        let prev = self.commits.fetch_add(n, Ordering::Relaxed);
        if prev / COMMITS_PER_FLUSH == (prev + n) / COMMITS_PER_FLUSH {
            txn.set_durability(Durability::None)?;
        }
        {
            let (mut bt, mut ct, mut pt) =
                (txn.open_table(BLOCKS)?, txn.open_table(COUNTERS)?, txn.open_table(PATTERNS)?);
            let mut dirty: Vec<u64> = Vec::new();
            for item in batch {
                bt.insert(item.block, encode(&item.record)?.as_slice())?;
                for &(id, dense) in &item.new_counters {
                    ct.insert(id, dense)?;
                }
                if let Some(k) = item.pattern_key &&
                    !dirty.contains(&k)
                {
                    dirty.push(k);
                }
            }
            for k in dirty {
                if let Some(rec) = patterns.get(&k) {
                    pt.insert(k, encode(rec)?.as_slice())?;
                }
            }
        }
        txn.commit()?;
        Ok(())
    }
    pub fn flush(&self) -> Result<()> {
        self.db.begin_write()?.commit()?;
        Ok(())
    }
}
impl Store<ReadOnlyDatabase> {
    pub fn open_readonly(path: &Path) -> Result<(Self, String)> {
        ensure!(path.exists(), "store {} does not exist", path.display());
        let db = ReadOnlyDatabase::open(path).map_err(|e| match e {
            redb::DatabaseError::DatabaseAlreadyOpen => {
                eyre::eyre!(
                    "store {} is held open read-write (a running backfill?)",
                    path.display()
                )
            }
            redb::DatabaseError::RepairAborted => eyre::eyre!(
                "store {} was not shut down cleanly and needs a read-write open to repair",
                path.display()
            ),
            e => eyre::eyre!("open store {} read-only: {e}", path.display()),
        })?;
        let store = Self { db, commits: AtomicU64::new(0) };
        let txn = store.db.begin_read()?;
        let meta = txn.open_table(META)?;
        check_schema(&meta, path, OLDEST_READABLE_SCHEMA)?;
        let bid = read_meta(&meta, "binary_id")?.unwrap_or_else(|| "<unset>".into());
        drop((meta, txn));
        Ok((store, bid))
    }
    pub fn open_for_build(path: &Path, binary_id: &str) -> Result<Self> {
        let (store, stored) = Self::open_readonly(path)?;
        check_binary_id(path, &stored, binary_id)?;
        Ok(store)
    }
}
impl<D: ReadableDatabase> Store<D> {
    pub fn universe(&self) -> Result<String> {
        let txn = self.db.begin_read()?;
        read_meta(&txn.open_table(META)?, "universe")?
            .ok_or_else(|| eyre::eyre!("store carries no universe stamp"))
    }
    pub fn counters(&self) -> Result<FxHashMap<u64, u32>> {
        self.db
            .begin_read()?
            .open_table(COUNTERS)?
            .iter()?
            .map(|r| r.map(|(k, v)| (k.value(), v.value())).map_err(Into::into))
            .collect()
    }
    pub fn patterns(&self) -> Result<FxHashMap<u64, PatternRecord>> {
        self.db
            .begin_read()?
            .open_table(PATTERNS)?
            .iter()?
            .map(|r| {
                let (k, v) = r?;
                Ok((k.value(), decode(v.value())?))
            })
            .collect()
    }
    pub fn blocks(
        &self,
        range: impl std::ops::RangeBounds<u64>,
        mut visit: impl FnMut(u64, BlockRecord),
    ) -> Result<()> {
        for row in self.db.begin_read()?.open_table(BLOCKS)?.range(range)? {
            let (k, v) = row?;
            visit(k.value(), decode(v.value())?);
        }
        Ok(())
    }
    pub fn block_records(&self, blocks: &[u64]) -> Result<HashMap<u64, BlockRecord>> {
        let txn = self.db.begin_read()?;
        let t = txn.open_table(BLOCKS)?;
        let mut found = HashMap::new();
        for n in blocks {
            if let Some(v) = t.get(n)? {
                found.insert(*n, decode(v.value())?);
            }
        }
        Ok(found)
    }
}
fn read_meta<T: ReadableTable<&'static str, &'static [u8]>>(
    meta: &T,
    key: &str,
) -> Result<Option<String>> {
    Ok(meta.get(key)?.map(|g| String::from_utf8_lossy(g.value()).into_owned()))
}
fn check_binary_id(path: &Path, stored: &str, binary_id: &str) -> Result<()> {
    ensure!(
        stored == binary_id,
        "store {} belongs to binary_id {stored}, current binary is {binary_id}",
        path.display()
    );
    Ok(())
}
fn check_schema<T: ReadableTable<&'static str, &'static [u8]>>(
    meta: &T,
    path: &Path,
    oldest: u32,
) -> Result<()> {
    let stored = match meta.get("schema_version")? {
        Some(g) => u32::from_le_bytes(
            g.value()
                .try_into()
                .map_err(|_| eyre::eyre!("store {}: malformed schema_version", path.display()))?,
        ),
        None => 1,
    };
    ensure!(
        (oldest..=SCHEMA_VERSION).contains(&stored),
        "store {} has schema v{stored}, expected v{oldest}..=v{SCHEMA_VERSION}",
        path.display()
    );
    Ok(())
}
pub(crate) fn encode<T: serde::Serialize>(v: &T) -> Result<Vec<u8>> {
    bincode::serde::encode_to_vec(v, BINCODE)
        .map_err(|e| eyre::eyre!("encode {}: {e}", std::any::type_name::<T>()))
}
pub(crate) fn encode_into<T: serde::Serialize>(v: &T, out: &mut Vec<u8>) -> Result<()> {
    struct W<'a>(&'a mut Vec<u8>);
    impl bincode::enc::write::Writer for W<'_> {
        fn write(&mut self, b: &[u8]) -> std::result::Result<(), bincode::error::EncodeError> {
            self.0.extend_from_slice(b);
            Ok(())
        }
    }
    bincode::serde::encode_into_writer(v, W(out), BINCODE)
        .map_err(|e| eyre::eyre!("encode {}: {e}", std::any::type_name::<T>()))
}
pub(crate) fn decode<T: serde::de::DeserializeOwned>(bytes: &[u8]) -> Result<T> {
    bincode::serde::decode_from_slice(bytes, BINCODE)
        .map(|(v, _)| v)
        .map_err(|e| eyre::eyre!("decode {}: {e}", std::any::type_name::<T>()))
}
pub fn pattern_base_key(sorted_ids: &[u64]) -> u64 {
    debug_assert!(sorted_ids.is_sorted());
    let mut h = rustc_hash::FxHasher::default();
    for id in sorted_ids {
        h.write_u64(*id);
    }
    h.finish()
}
pub fn resolve_pattern_slot(
    patterns: &FxHashMap<u64, PatternRecord>,
    sorted_ids: &[u64],
    bitmap: &BitSet,
) -> (u64, bool) {
    let mut key = pattern_base_key(sorted_ids);
    loop {
        match patterns.get(&key) {
            None => return (key, false),
            Some(r) if r.bitmap == *bitmap => return (key, true),
            Some(_) => key = key.wrapping_add(PROBE_STEP),
        }
    }
}
#[derive(Debug, Default)]
pub struct ElapsedStats {
    counts: BTreeMap<u64, u64>,
    blocks: u64,
    total_ms: u64,
}
impl ElapsedStats {
    pub fn record(&mut self, ms: u64) {
        *self.counts.entry(ms).or_default() += 1;
        self.blocks += 1;
        self.total_ms += ms;
    }
    pub fn blocks(&self) -> u64 {
        self.blocks
    }
    pub fn summary(&self) -> Option<(f64, u64, u64, u64)> {
        let (max, n) = (*self.counts.keys().next_back()?, self.blocks);
        let at = |rank: u64| {
            let mut seen = 0;
            self.counts.iter().find_map(|(&ms, &c)| {
                seen += c;
                (seen > rank).then_some(ms)
            })
        };
        Some((self.total_ms as f64 / n as f64, at(n / 2)?, at((n * 95 / 100).min(n - 1))?, max))
    }
}

#[cfg(test)]
pub(crate) mod test_support {
    use std::sync::Arc;

    use super::*;
    use crate::spool::DataDir;
    pub(crate) fn temp_store() -> (tempfile::TempDir, Arc<DataDir>, Store) {
        let tmp = tempfile::tempdir().unwrap();
        let dirs = Arc::new(DataDir::new(tmp.path()));
        dirs.ensure_layout().unwrap();
        let store = Store::open(&dirs.store_path(), "test-id", "f").unwrap();
        (tmp, dirs, store)
    }
    pub(crate) fn pattern(bits: &[u32], rep: u64) -> PatternRecord {
        PatternRecord::first_seen(BitSet::from_indices(bits.iter().copied()), rep, 100)
    }
    pub(crate) fn block(status: BlockStatus, pattern_key: Option<u64>) -> BlockRecord {
        BlockRecord {
            hash: B256::ZERO,
            status,
            pattern_key,
            gas_used: 0,
            tx_count: 0,
            elapsed_ms: 0,
            error: None,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::{test_support::pattern, *};
    #[test]
    fn store_guards_probing_readonly_and_stats() {
        let ids = [100u64, 200, 300];
        let base = pattern_base_key(&ids);
        let mut pats: FxHashMap<u64, PatternRecord> =
            [(base, pattern(&[7], 1))].into_iter().collect();
        let (target, probed) = (pattern(&[0, 1, 2], 1), base.wrapping_add(PROBE_STEP));
        assert_eq!(resolve_pattern_slot(&pats, &ids, &target.bitmap), (probed, false));
        pats.insert(probed, target.clone());
        assert_eq!(resolve_pattern_slot(&pats, &ids, &target.bitmap), (probed, true));
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("store.redb");
        let batch: Vec<_> = [5u64, 10, 15, 20]
            .into_iter()
            .map(|block| PendingCommit {
                block,
                record: test_support::block(BlockStatus::Ok, None),
                new_counters: Vec::new(),
                pattern_key: None,
            })
            .collect();
        {
            let store = Store::open(&path, "megaevm:aaa:fx1", "u").unwrap();
            assert!(Store::open_readonly(&path).is_err());
            store.commit_batch(&batch, &FxHashMap::default()).unwrap();
            store.flush().unwrap();
        }
        assert!(Store::open(&path, "megaevm:bbb:fx2", "u").is_err());
        assert!(Store::open(&path, "megaevm:aaa:fx1", "other").is_err());
        let (ro, bid) = Store::open_readonly(&path).unwrap();
        assert_eq!(bid, "megaevm:aaa:fx1");
        let mut named: Vec<u64> = ro.block_records(&[5, 20, 99]).unwrap().into_keys().collect();
        named.sort_unstable();
        let mut range = Vec::new();
        ro.blocks(10..=15, |n, _| range.push(n)).unwrap();
        assert_eq!((named, range), (vec![5, 20], vec![10, 15]));
        drop(ro);
        let set_schema = |v: u32| {
            let db = Database::open(&path).unwrap();
            let txn = db.begin_write().unwrap();
            txn.open_table(META)
                .unwrap()
                .insert("schema_version", v.to_le_bytes().as_slice())
                .unwrap();
            txn.commit().unwrap();
        };
        set_schema(1);
        assert!(
            Store::open_readonly(&path).is_ok() &&
                Store::open(&path, "megaevm:aaa:fx1", "u").is_err()
        );
        set_schema(SCHEMA_VERSION + 1);
        assert!(Store::open_readonly(&path).is_err());
        let mut stats = ElapsedStats::default();
        assert_eq!(stats.summary(), None);
        for ms in (1..=100).rev().chain(1..=100) {
            stats.record(ms);
        }
        assert_eq!(stats.summary(), Some((50.5, 51, 96, 100)));
    }
}
