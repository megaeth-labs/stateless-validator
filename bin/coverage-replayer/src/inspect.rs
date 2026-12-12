//! Read-only store inspection and candidate-pool export (skips `binary_id` check).
use std::{
    collections::BTreeSet,
    path::{Path, PathBuf},
};

use clap::Args;
use eyre::Result;
use rustc_hash::FxHashMap;

use crate::{
    setcover::{antichain, select_cover, universe_size},
    spool::DataDir,
    store::{BlockStatus, ElapsedStats, PatternRecord, Store},
};
#[derive(Args, Debug, Clone)]
pub struct InspectArgs {
    #[clap(long, env = "COVERAGE_REPLAYER_DATA_DIR")]
    pub data_dir: PathBuf,
    #[clap(long, default_value_t = 10)]
    pub top: usize,
    #[clap(long)]
    pub dump_pool: Option<PathBuf>,
    #[clap(long)]
    pub no_cover_preview: bool,
}
pub fn run(args: InspectArgs) -> Result<()> {
    let dirs = DataDir::new(&args.data_dir);
    let (store, binary_id) = Store::open_readonly(&dirs.store_path())?;
    let patterns = store.patterns()?;
    println!("binary_id: {binary_id}\n");
    let (mut total, mut ok, mut txs, mut gas) = (0usize, 0usize, 0u64, 0u128);
    let (mut elapsed, mut q) = (ElapsedStats::default(), Vec::new());
    store.blocks(.., |n, r| {
        total += 1;
        if r.status == BlockStatus::Ok {
            ok += 1;
            elapsed.record(r.elapsed_ms);
            txs += r.tx_count;
            gas += r.gas_used as u128;
        } else {
            q.push((n, r.status, r.error.unwrap_or_default()));
        }
    })?;
    let div = q.iter().filter(|x| x.1 == BlockStatus::Divergent).count();
    println!("blocks: total={total} ok={ok} divergent={div} error={}", q.len() - div);
    if let Some((avg, p50, p95, max)) = elapsed.summary() {
        println!("worker elapsed_ms: avg={avg:.0} p50={p50} p95={p95} max={max}");
        println!("txs total={txs}  gas total={gas}");
    }
    if !q.is_empty() {
        println!("quarantined blocks:");
        for (n, st, e) in &q {
            println!("  {n}: {st:?} {e}");
        }
    }
    let u = universe_size(&patterns);
    let mut hits: Vec<(&u64, &PatternRecord)> = patterns.iter().collect();
    let singletons = hits.iter().filter(|(_, r)| r.hit_count == 1).count();
    let bits: Vec<u64> = hits.iter().map(|(_, r)| r.bits).collect();
    let avg_b = bits.iter().sum::<u64>() as f64 / bits.len().max(1) as f64;
    let np = hits.len();
    println!(
        "\npatterns: {np} (singletons={singletons} = {:.1}%)  universe={u} counters",
        100.0 * singletons as f64 / np.max(1) as f64
    );
    println!(
        "pattern bits: min={} avg={avg_b:.0} max={}",
        bits.iter().min().copied().unwrap_or(0),
        bits.iter().max().copied().unwrap_or(0)
    );
    hits.sort_by_key(|(_, r)| std::cmp::Reverse(r.hit_count));
    println!("top {} patterns by hit_count:", args.top);
    for (k, r) in hits.iter().take(args.top) {
        println!(
            "  {k:016x}  hits={:<6} bits={:<6} representative={} ({}..={})",
            r.hit_count, r.bits, r.representative, r.first_block, r.last_block
        );
    }
    let preview_ac = (!args.no_cover_preview).then(|| {
        let out = select_cover(&patterns);
        let dom = patterns.len() - out.antichain.len();
        println!(
            "\nantichain: {dom} of {} patterns are strictly dominated ({:.1}%)",
            patterns.len(),
            100.0 * dom as f64 / patterns.len().max(1) as f64
        );
        println!("\ngreedy selection preview (matches a real set-cover run):");
        for (k, rep, gain) in &out.selected {
            println!("  {rep:>12}  gain={gain:<6} bits={}", patterns[k].bits);
        }
        println!("  => {} blocks cover all {} counters", out.selected.len(), out.universe_counters);
        out.antichain
    });
    if let Some(path) = &args.dump_pool {
        let ac = preview_ac.unwrap_or_else(|| antichain(&patterns));
        let n = write_pool(path, &patterns, &ac, &binary_id)?;
        println!("\ncandidate pool: {n} blocks written to {}", path.display());
    }
    if dirs.manifest_path().exists() {
        let m = crate::setcover::Manifest::read(&dirs.manifest_path())?;
        println!(
            "\nmanifest: {} blocks cover {} counters (generated_at_unix={})",
            m.blocks.len(),
            m.universe_counters,
            m.generated_at_unix
        );
    }
    Ok(())
}
fn write_pool(
    path: &Path,
    patterns: &FxHashMap<u64, PatternRecord>,
    ac: &[u64],
    binary_id: &str,
) -> Result<usize> {
    let blocks: BTreeSet<u64> = ac.iter().map(|k| patterns[k].representative).collect();
    let mut out = format!(
        "# coverage-replayer candidate pool (antichain representatives)\n\
         # binary_id: {binary_id}\n\
         # generated_at_unix: {}\n\
         # patterns: {} total, {} antichain, {} dominated\n\
         # blocks: {}\n",
        crate::setcover::unix_now(),
        patterns.len(),
        ac.len(),
        patterns.len() - ac.len(),
        blocks.len()
    );
    for n in &blocks {
        out.push_str(&format!("{n}\n"));
    }
    stateless_common::atomic_write::write_atomic(path, out.as_bytes())?;
    Ok(blocks.len())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::store::test_support::{block as mk_block, pattern as pat, temp_store};
    #[test]
    fn pool_export_keeps_antichain_and_commented_header() {
        let (dir, dirs, store) = temp_store();
        let (mut batch, mut pats) = (Vec::new(), FxHashMap::default());
        for (n, bits) in [(10u64, vec![0u32, 1, 2]), (20, vec![0, 1]), (30, vec![3])] {
            pats.insert(n, pat(&bits, n));
            batch.push(crate::store::PendingCommit {
                block: n,
                record: mk_block(BlockStatus::Ok, Some(n)),
                new_counters: bits.iter().map(|&b| (b as u64, b)).collect(),
                pattern_key: Some(n),
            });
        }
        store.commit_batch(&batch, &pats).unwrap();
        store.flush().unwrap();
        drop(store);
        for no_cover_preview in [false, true] {
            let pool = dir.path().join(format!("pool-{no_cover_preview}.txt"));
            run(InspectArgs {
                data_dir: dirs.root.clone(),
                top: 3,
                dump_pool: Some(pool.clone()),
                no_cover_preview,
            })
            .unwrap();
            let txt = std::fs::read_to_string(&pool).unwrap();
            assert_eq!(txt.lines().take_while(|l| l.starts_with('#')).count(), 5);
            assert_eq!(stateless_common::block_list::read_block_list(&pool).unwrap(), vec![10, 30]);
        }
    }
}
