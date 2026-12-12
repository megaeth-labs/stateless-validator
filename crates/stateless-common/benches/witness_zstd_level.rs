//! Compares zstd levels for the witness payload (`cargo bench -p stateless-common --bench
//! witness_zstd_level`).
use std::{
    hint::black_box,
    time::{Duration, Instant},
};

use stateless_common::{WITNESS_ZSTD_LEVEL, encode_witness_payload};
use stateless_test_utils::fixtures::TestFixtures;
const PREVIOUS_LEVEL: i32 = 9;
const RUNS: usize = 30;
const BIG_WITNESS_PATH: &str =
    concat!(env!("CARGO_MANIFEST_DIR"), "/../../test_data/mainnet/bench/6906405.zst");
fn main() {
    let fx = TestFixtures::mainnet_shared();
    let (blk, fx_raw) = fx
        .paired_blocks()
        .into_iter()
        .map(|(n, h)| {
            let (sz, comp) =
                encode_witness_payload(&fx.salt_witnesses[&h], &fx.mpt_witness(&h)).unwrap();
            (n, sz, comp)
        })
        .max_by_key(|(_, sz, _)| *sz)
        .map(|(n, _, c)| (n, zstd::decode_all(c.as_slice()).unwrap()))
        .unwrap();
    let big_raw = zstd::decode_all(std::fs::read(BIG_WITNESS_PATH).unwrap().as_slice()).unwrap();
    for (src, raw) in [
        (format!("mainnet block {blk} witness, largest fixture"), fx_raw),
        ("mainnet block 6906405 witness".into(), big_raw),
    ] {
        let measure = |lvl: i32| {
            let c = zstd::encode_all(raw.as_slice(), lvl).unwrap();
            let ct = median(|| zstd::encode_all(black_box(raw.as_slice()), lvl).unwrap());
            let dt = median(|| zstd::decode_all(black_box(c.as_slice())).unwrap());
            (lvl, ct, dt, c.len())
        };
        let [cur, prev] = [measure(WITNESS_ZSTD_LEVEL), measure(PREVIOUS_LEVEL)];
        println!(
            "witness zstd level comparison ({src}, median of {RUNS} runs)\n  uncompressed: {} B ({:.2} MiB)",
            raw.len(),
            raw.len() as f64 / 1048576.0
        );
        for (l, ct, dt, sz) in [cur, prev] {
            println!(
                "  {l:>5} | {:.2} ms | {:.2} ms | {sz:>13} B | {:.2}x",
                ct.as_secs_f64() * 1e3,
                dt.as_secs_f64() * 1e3,
                raw.len() as f64 / sz as f64
            );
        }
        println!(
            "  level {WITNESS_ZSTD_LEVEL} vs {PREVIOUS_LEVEL}: {:.1}x faster, {:+.1}% size, {:+.1}% decompress\n",
            prev.1.as_secs_f64() / cur.1.as_secs_f64(),
            (cur.3 as f64 - prev.3 as f64) / prev.3 as f64 * 100.0,
            (cur.2.as_secs_f64() - prev.2.as_secs_f64()) / prev.2.as_secs_f64() * 100.0,
        );
    }
}
fn median<T>(mut op: impl FnMut() -> T) -> Duration {
    for _ in 0..3 {
        black_box(op());
    }
    let mut s: Vec<Duration> = (0..RUNS)
        .map(|_| {
            let t = Instant::now();
            black_box(op());
            t.elapsed()
        })
        .collect();
    s.sort_unstable();
    s[s.len() / 2]
}
