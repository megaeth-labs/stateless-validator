//! `--block-list` mode: replay an explicit list of block numbers through fetch + validate.
use std::{
    collections::BTreeMap,
    fs::File,
    io::{BufWriter, Write},
    path::Path,
    sync::Arc,
    time::{Duration, Instant},
};

use alloy_primitives::BlockHash;
use eyre::{Result, WrapErr, ensure};
use stateless_common::{atomic_write::write_atomic, block_list::read_block_list};
use stateless_core::{
    ErrorAction,
    pipeline::{BlockFetcher, BlockProcessor},
};
use tokio::{sync::Semaphore, task::JoinSet};
use tracing::info;

use crate::chain_sync::{ValidatorFetcher, ValidatorProcessor};
const SLOWEST_SHOWN: usize = 5;
const PROGRESS_EVERY: Duration = Duration::from_secs(10);
pub const RESULTS_FILE: &str = "results.jsonl";
pub const RETRY_FILE: &str = "failed.txt";
const RETRY_LIST_PENDING: &str =
    "# the run did not finish: no retry list was written; see results.jsonl\n";
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Status {
    Validated,
    FetchTimeout,
    FetchFailed,
    ProcessTimeout,
    ValidationFailed,
}
impl Status {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Validated => "validated",
            Self::FetchTimeout => "fetch_timeout",
            Self::FetchFailed => "fetch_failed",
            Self::ProcessTimeout => "process_timeout",
            Self::ValidationFailed => "validation_failed",
        }
    }
}
#[derive(Clone, Debug)]
pub struct BlockOutcome {
    pub number: u64,
    pub hash: Option<BlockHash>,
    pub status: Status,
    pub message: Option<String>,
    pub retryable: bool,
    pub elapsed: Duration,
}
impl BlockOutcome {
    pub fn to_json_line(&self) -> String {
        use std::fmt::Write as _;
        let mut s = String::with_capacity(192);
        let _ = write!(s, "{{\"block\":{},\"hash\":", self.number);
        match self.hash {
            Some(h) => {
                let _ = write!(s, "\"{h}\"");
            }
            None => s.push_str("null"),
        }
        let _ = write!(
            s,
            ",\"status\":\"{}\",\"ms\":{},\"retryable\":{},\"message\":",
            self.status.as_str(),
            self.elapsed.as_millis() as u64,
            self.retryable,
        );
        match &self.message {
            Some(m) => s.push_str(&serde_json::to_string(m).expect("string json")),
            None => s.push_str("null"),
        }
        s.push('}');
        s
    }
}
#[derive(Clone, Debug)]
pub struct ReplayConfig {
    pub concurrency: usize,
    pub validate_concurrency: usize,
    pub block_timeout: Duration,
}
#[derive(Clone, Debug, Default)]
pub struct ReplaySummary {
    pub total: usize,
    pub failed: Vec<BlockOutcome>,
    pub elapsed: Duration,
    pub slowest: Vec<(u64, Duration)>,
}
impl ReplaySummary {
    fn record(&mut self, o: &BlockOutcome) {
        self.total += 1;
        if o.status != Status::Validated {
            self.failed.push(o.clone());
        }
        self.slowest.push((o.number, o.elapsed));
        self.slowest.sort_by_key(|&(_, e)| std::cmp::Reverse(e));
        self.slowest.truncate(SLOWEST_SHOWN);
    }
    pub fn validated(&self) -> usize {
        self.total - self.failed.len()
    }
    pub fn rate(&self) -> f64 {
        let s = self.elapsed.as_secs_f64();
        if s > 0.0 { self.total as f64 / s } else { 0.0 }
    }
    pub fn failed_list(&self) -> String {
        let mut nums: Vec<u64> = self.failed.iter().map(|o| o.number).collect();
        nums.sort_unstable();
        let mut out = format!("# blocks that did not validate: {}\n", nums.len());
        for n in nums {
            out.push_str(&format!("{n}\n"));
        }
        out
    }
    pub fn render(&self) -> String {
        let mut out = format!(
            "replayed {} blocks in {:.1}s ({:.1} blocks/s): {} validated, {} not validated\n",
            self.total,
            self.elapsed.as_secs_f64(),
            self.rate(),
            self.validated(),
            self.failed.len(),
        );
        let mut by_st = BTreeMap::new();
        for o in &self.failed {
            *by_st.entry(o.status.as_str()).or_insert(0usize) += 1;
        }
        for (s, c) in by_st {
            out.push_str(&format!("  {s}: {c}\n"));
        }
        if !self.slowest.is_empty() {
            let sl: Vec<String> = self
                .slowest
                .iter()
                .map(|(n, e)| format!("{n} ({:.1}s)", e.as_secs_f64()))
                .collect();
            out.push_str(&format!("slowest: {}\n", sl.join(", ")));
        }
        out
    }
}
async fn replay_one(
    f: &ValidatorFetcher,
    p: &ValidatorProcessor,
    slots: &Semaphore,
    number: u64,
    to: Duration,
) -> BlockOutcome {
    let t0 = Instant::now();
    let (hash, status, message, retryable) = match tokio::time::timeout(to, f.fetch(number)).await {
        Err(_) => (
            None,
            Status::FetchTimeout,
            Some(format!("block and witness not fetched within {to:?}")),
            true,
        ),
        Ok(Err(e)) => (None, Status::FetchFailed, Some(format!("{e:#}")), true),
        Ok(Ok(task)) => {
            let hash = Some(task.block.header.hash);
            let _slot = slots.acquire().await.expect("never closed");
            match tokio::time::timeout(to, p.process(task)).await {
                Err(_) => (
                    hash,
                    Status::ProcessTimeout,
                    Some(format!("not validated within {to:?}")),
                    true,
                ),
                Ok(Ok(_)) => (hash, Status::Validated, None, false),
                Ok(Err(err)) => (
                    hash,
                    Status::ValidationFailed,
                    Some(err.error.clone()),
                    p.error_action(&err) == ErrorAction::Retry,
                ),
            }
        }
    };
    BlockOutcome { number, hash, status, message, retryable, elapsed: t0.elapsed() }
}
pub async fn replay_block_list(
    fetcher: Arc<ValidatorFetcher>,
    processor: Arc<ValidatorProcessor>,
    blocks: Vec<u64>,
    cfg: &ReplayConfig,
    mut sink: impl FnMut(&BlockOutcome) -> Result<()>,
) -> Result<ReplaySummary> {
    ensure!(cfg.concurrency > 0 && cfg.validate_concurrency > 0, "concurrency must be at least 1");
    let (started, total) = (Instant::now(), blocks.len());
    let head = tokio::time::timeout(cfg.block_timeout, fetcher.latest_block_number())
        .await
        .wrap_err_with(|| {
            format!("the chain head was not read within {:?}", cfg.block_timeout)
        })??;
    info!(
        blocks = total,
        head,
        concurrency = cfg.concurrency,
        validate_concurrency = cfg.validate_concurrency,
        "Replaying block list"
    );
    let slots = Arc::new(Semaphore::new(cfg.validate_concurrency));
    let spawn = |tasks: &mut JoinSet<BlockOutcome>, n: u64| {
        let (f, p, s, t) =
            (Arc::clone(&fetcher), Arc::clone(&processor), Arc::clone(&slots), cfg.block_timeout);
        tasks.spawn(async move { replay_one(&f, &p, &s, n, t).await });
    };
    let (mut pending, mut tasks) = (blocks.into_iter(), JoinSet::new());
    for n in pending.by_ref().take(cfg.concurrency) {
        spawn(&mut tasks, n);
    }
    let (mut summary, mut last) = (ReplaySummary::default(), Instant::now());
    while let Some(joined) = tasks.join_next().await {
        let outcome = joined.wrap_err("a replay task panicked or was cancelled")?;
        sink(&outcome)?;
        summary.record(&outcome);
        if let Some(n) = pending.next() {
            spawn(&mut tasks, n);
        }
        if last.elapsed() >= PROGRESS_EVERY {
            last = Instant::now();
            info!(done = summary.total, total, failed = summary.failed.len(), "Replay progress");
        }
    }
    summary.elapsed = started.elapsed();
    Ok(summary)
}
pub async fn run(
    list: &Path,
    out_dir: &Path,
    fetcher: Arc<ValidatorFetcher>,
    processor: Arc<ValidatorProcessor>,
    cfg: &ReplayConfig,
) -> Result<()> {
    let blocks = read_block_list(list)?;
    std::fs::create_dir_all(out_dir)
        .wrap_err_with(|| format!("cannot create {}", out_dir.display()))?;
    let (res_p, ret_p) = (out_dir.join(RESULTS_FILE), out_dir.join(RETRY_FILE));
    let mut results = BufWriter::new(
        File::create(&res_p).wrap_err_with(|| format!("cannot create {}", res_p.display()))?,
    );
    write_atomic(&ret_p, RETRY_LIST_PENDING.as_bytes())?;
    let summary = replay_block_list(fetcher, processor, blocks, cfg, |o| {
        writeln!(results, "{}", o.to_json_line())?;
        results.flush()?;
        Ok(())
    })
    .await?;
    write_atomic(&ret_p, summary.failed_list().as_bytes())?;
    println!("{}\nresults: {}\nretry list: {}", summary.render(), res_p.display(), ret_p.display());
    ensure!(
        summary.failed.is_empty(),
        "{} of {} blocks did not validate",
        summary.failed.len(),
        summary.total
    );
    Ok(())
}

#[cfg(test)]
mod tests {
    use stateless_common::block_list::parse_block_list;

    use super::*;
    fn mk(number: u64, status: Status, ms: u64) -> BlockOutcome {
        BlockOutcome {
            number,
            hash: None,
            status,
            message: (status != Status::Validated).then(|| format!("boom {number}")),
            retryable: false,
            elapsed: Duration::from_millis(ms),
        }
    }
    #[test]
    fn summary_retry_list_and_json_line() {
        let mut s = ReplaySummary::default();
        for (n, st, ms) in [
            (10, Status::Validated, 40),
            (11, Status::FetchTimeout, 300_000),
            (12, Status::Validated, 90),
            (13, Status::ValidationFailed, 20),
            (14, Status::Validated, 10),
            (15, Status::Validated, 5),
            (16, Status::Validated, 6),
        ] {
            s.record(&mk(n, st, ms));
        }
        s.elapsed = Duration::from_secs(7);
        assert_eq!(
            (s.total, s.validated(), s.failed.len(), s.slowest.len(), s.slowest[0].0),
            (7, 5, 2, SLOWEST_SHOWN, 11)
        );
        assert!(
            (s.rate() - 1.0).abs() < 1e-9 &&
                parse_block_list(&s.failed_list()).unwrap() == vec![11, 13]
        );
        let r = s.render();
        assert!(
            r.contains("5 validated, 2 not validated") &&
                r.contains("fetch_timeout: 1") &&
                r.contains("slowest: 11 (300.0s)")
        );
        let mut ok_s = ReplaySummary::default();
        ok_s.record(&mk(1, Status::Validated, 1));
        assert!(parse_block_list(&ok_s.failed_list()).unwrap().is_empty());
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join(RETRY_FILE);
        write_atomic(&path, RETRY_LIST_PENDING.as_bytes()).unwrap();
        assert!(read_block_list(&path).unwrap_err().to_string().contains("holds no block numbers"));
        let line = mk(8, Status::ValidationFailed, 12).to_json_line();
        let v: serde_json::Value = serde_json::from_str(&line).unwrap();
        assert_eq!(
            (v["block"].as_u64(), v["status"].as_str(), v["ms"].as_u64(), v["message"].as_str()),
            (Some(8), Some("validation_failed"), Some(12), Some("boom 8"))
        );
        assert!(v["hash"].is_null() && !line.contains('\n'));
    }
}
