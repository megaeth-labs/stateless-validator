//! Greedy set cover with antichain pruning and redundancy elimination over stored patterns.
use std::path::{Path, PathBuf};

use clap::Args;
use eyre::{Context, Result};
use rustc_hash::FxHashMap;
use serde::{Deserialize, Serialize};
use tracing::info;

use crate::{
    bitset::BitSet,
    spool::DataDir,
    store::{BINARY_ID, PatternRecord, Store},
};
#[derive(Args, Debug, Clone)]
pub struct SetCoverArgs {
    #[clap(long, env = "COVERAGE_REPLAYER_DATA_DIR")]
    pub data_dir: PathBuf,
    #[clap(long)]
    pub manifest_out: Option<PathBuf>,
}
#[derive(Debug, Serialize, Deserialize)]
pub struct Manifest {
    pub binary_id: String,
    pub universe: String,
    pub generated_at_unix: u64,
    pub universe_counters: u64,
    pub blocks: Vec<ManifestBlock>,
}
#[derive(Debug, Serialize, Deserialize)]
pub struct ManifestBlock {
    pub number: u64,
    pub hash: String,
    pub pattern: String,
    pub gain: u64,
    pub bits: u64,
}
impl Manifest {
    pub fn read(path: &Path) -> Result<Self> {
        let s = std::fs::read_to_string(path)
            .wrap_err_with(|| format!("read manifest {}", path.display()))?;
        serde_json::from_str(&s).wrap_err_with(|| format!("parse manifest {}", path.display()))
    }
}
impl ManifestBlock {
    pub fn pattern_key(&self) -> Result<u64> {
        u64::from_str_radix(&self.pattern, 16)
            .wrap_err_with(|| format!("bad pattern key {:?} in manifest", self.pattern))
    }
}
pub fn unix_now() -> u64 {
    std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map_or(0, |d| d.as_secs())
}
pub fn run(args: SetCoverArgs) -> Result<()> {
    let dirs = DataDir::new(&args.data_dir);
    let store = Store::open_for_build(&dirs.store_path(), BINARY_ID)?;
    let patterns = store.patterns()?;
    info!(patterns = patterns.len(), "computing greedy set cover");
    let out = select_cover(&patterns);
    info!(
        pruned = patterns.len() - out.antichain.len(),
        antichain = out.antichain.len(),
        "dominated patterns excluded from the candidates"
    );
    for rep in &out.redundant_removed {
        info!(block = rep, "selected early but redundant after later picks — removed");
    }
    let reps: Vec<u64> = out.selected.iter().map(|(_, r, _)| *r).collect();
    let recs = store.block_records(&reps)?;
    let blocks: Vec<ManifestBlock> = out
        .selected
        .iter()
        .map(|(k, r, gain)| ManifestBlock {
            number: *r,
            hash: recs.get(r).map_or_else(|| "0x0".into(), |b| format!("{:#x}", b.hash)),
            pattern: format!("{k:016x}"),
            gain: *gain,
            bits: patterns[k].bits,
        })
        .collect();
    let manifest = Manifest {
        binary_id: BINARY_ID.into(),
        universe: store.universe()?,
        generated_at_unix: unix_now(),
        universe_counters: out.universe_counters,
        blocks,
    };
    let dst = args.manifest_out.unwrap_or_else(|| dirs.manifest_path());
    stateless_common::atomic_write::write_atomic(
        &dst,
        serde_json::to_string_pretty(&manifest)?.as_bytes(),
    )?;
    info!(
        selected = manifest.blocks.len(),
        covered = manifest.universe_counters,
        out = %dst.display(),
        "set cover written"
    );
    for b in &manifest.blocks {
        info!(block = b.number, gain = b.gain, bits = b.bits, "selected");
    }
    Ok(())
}
pub struct CoverOutcome {
    pub selected: Vec<(u64, u64, u64)>,
    pub antichain: Vec<u64>,
    pub redundant_removed: Vec<u64>,
    pub universe_counters: u64,
}
pub fn universe_size(patterns: &FxHashMap<u64, PatternRecord>) -> u64 {
    let mut u = BitSet::new();
    for rec in patterns.values() {
        u.union_with(&rec.bitmap);
    }
    u.count_ones()
}
pub fn select_cover(patterns: &FxHashMap<u64, PatternRecord>) -> CoverOutcome {
    let (universe_counters, ac) = (universe_size(patterns), antichain(patterns));
    let mut rem: Vec<(u64, &PatternRecord)> = ac.iter().map(|k| (*k, &patterns[k])).collect();
    let (mut covered, mut sel) = (BitSet::new(), Vec::new());
    while let Some((gain, _, idx)) = rem
        .iter()
        .enumerate()
        .map(|(i, (_, r))| (r.bitmap.andnot_count(&covered), r.representative, i))
        .filter(|&(g, _, _)| g > 0)
        .max_by_key(|&(g, b, _)| (g, b))
    {
        let (k, r) = rem.swap_remove(idx);
        covered.union_with(&r.bitmap);
        sel.push((k, r.representative, gain));
    }
    debug_assert_eq!(covered.count_ones(), universe_counters);
    let mut keep = vec![true; sel.len()];
    for i in 0..sel.len() {
        let mut others = BitSet::new();
        for (j, (ok, _, _)) in sel.iter().enumerate() {
            if j != i && keep[j] {
                others.union_with(&patterns[ok].bitmap);
            }
        }
        keep[i] = !patterns[&sel[i].0].bitmap.is_subset_of(&others);
    }
    let (kept, removed): (Vec<_>, Vec<_>) = sel.into_iter().zip(keep).partition(|(_, k)| *k);
    CoverOutcome {
        selected: kept.into_iter().map(|(p, _)| p).collect(),
        antichain: ac,
        redundant_removed: removed.into_iter().map(|((_, r, _), _)| r).collect(),
        universe_counters,
    }
}
pub(crate) fn antichain(patterns: &FxHashMap<u64, PatternRecord>) -> Vec<u64> {
    let mut ordered: Vec<(&u64, &PatternRecord)> = patterns.iter().collect();
    ordered.sort_by_key(|(_, r)| std::cmp::Reverse(r.bits));
    let (mut kept, mut postings): (Vec<(&u64, &PatternRecord)>, Vec<Vec<u32>>) =
        (Vec::new(), Vec::new());
    for (k, rec) in ordered {
        let (mut shortest, mut unseen): (Option<&[u32]>, bool) = (None, false);
        for c in rec.bitmap.iter_ones() {
            match postings.get(c as usize) {
                Some(l) if !l.is_empty() => {
                    if shortest.is_none_or(|s| l.len() < s.len()) {
                        shortest = Some(l);
                    }
                }
                _ => {
                    unseen = true;
                    break;
                }
            }
        }
        let dom = !unseen &&
            match shortest {
                Some(l) => l.iter().any(|&i| kept[i as usize].1.dominates(rec)),
                None => kept.iter().any(|(_, r)| r.dominates(rec)),
            };
        if !dom {
            let idx = kept.len() as u32;
            for c in rec.bitmap.iter_ones() {
                let c = c as usize;
                if c >= postings.len() {
                    postings.resize_with(c + 1, Vec::new);
                }
                postings[c].push(idx);
            }
            kept.push((k, rec));
        }
    }
    kept.into_iter().map(|(k, _)| *k).collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::store::test_support::pattern as pat;
    fn map(it: impl IntoIterator<Item = (u64, PatternRecord)>) -> FxHashMap<u64, PatternRecord> {
        it.into_iter().collect()
    }
    fn blocks(p: &FxHashMap<u64, PatternRecord>) -> (Vec<u64>, CoverOutcome) {
        let out = select_cover(p);
        let mut b: Vec<u64> = out.selected.iter().map(|(_, r, _)| *r).collect();
        b.sort_unstable();
        (b, out)
    }
    #[test]
    fn set_cover_dominance_ties_and_redundancy() {
        let (b, out) = blocks(&map([
            (1, pat(&[0, 1, 2, 3], 10)),
            (2, pat(&[0, 1], 20)),
            (3, pat(&[4, 5], 30)),
            (4, pat(&[5], 40)),
        ]));
        assert_eq!((b, out.universe_counters), (vec![10, 30], 6));
        let tied = map([(1, pat(&[0, 1], 55)), (2, pat(&[2, 3], 99))]);
        assert_eq!((select_cover(&tied).selected[0].1, blocks(&tied).0), (99, vec![55, 99]));
        let (b, out) = blocks(&map([
            (1, pat(&[0, 1, 2, 3, 4, 5], 10)),
            (2, pat(&[0, 1, 2, 6], 20)),
            (3, pat(&[3, 4, 5, 7], 30)),
        ]));
        assert!(b == vec![20, 30] && out.redundant_removed.contains(&10));
        assert_eq!(antichain(&map([(1, pat(&[], 10))])), vec![1]);
        assert_eq!(antichain(&map([(1, pat(&[], 10)), (2, pat(&[7], 20))])), vec![2]);
    }
    #[test]
    fn indexed_antichain_matches_quadratic_oracle() {
        for seed in 1..=6u64 {
            let mut s = seed | 1;
            let mut next = || {
                s ^= s >> 12;
                s ^= s << 25;
                s ^= s >> 27;
                s.wrapping_mul(0x2545_F491_4F6C_DD1D)
            };
            let (mut pats, mut key, mut hubs) = (FxHashMap::default(), 1u64, Vec::new());
            for _ in 0..8 {
                let bits: Vec<u32> = (0..96).filter(|_| next() % 100 < 40).collect();
                hubs.push(bits.clone());
                pats.insert(key, pat(&bits, key));
                key += 1;
            }
            for _ in 0..200 {
                let (h, drop) = (&hubs[(next() % hubs.len() as u64) as usize], next() % 6);
                let bits: Vec<u32> = h
                    .iter()
                    .copied()
                    .filter(|_| drop == 0 || next() % (h.len() as u64 + 1) >= drop)
                    .collect();
                pats.insert(key, pat(&bits, key));
                key += 1;
            }
            pats.insert(key, pat(&[], key));
            let mut ord: Vec<_> = pats.iter().collect();
            ord.sort_by_key(|(_, r)| std::cmp::Reverse(r.bits));
            let mut keep = vec![true; ord.len()];
            for i in 0..ord.len() {
                if (0..i).any(|j| keep[j] && ord[j].1.dominates(ord[i].1)) {
                    keep[i] = false;
                }
            }
            let mut oracle: Vec<u64> =
                ord.iter().zip(keep).filter(|(_, k)| *k).map(|((k, _), _)| **k).collect();
            oracle.sort_unstable();
            let mut got = antichain(&pats);
            got.sort_unstable();
            assert_eq!(got, oracle);
        }
    }
}
