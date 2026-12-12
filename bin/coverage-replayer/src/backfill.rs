//! Backfill driver: fetch → spool → resident worker pool → judge (with async background archive).
use std::{
    ops::RangeInclusive,
    path::PathBuf,
    sync::{
        Arc, Mutex,
        atomic::{AtomicU64, Ordering},
    },
    time::{Duration, Instant},
};

use alloy_primitives::{B256, Bytes};
use clap::Args;
use eyre::{Context, Result, bail, ensure};
use rustc_hash::{FxHashMap, FxHashSet};
use stateless_common::{
    RpcClient, RpcClientConfig, atomic_write::write_scratch, block_list::read_block_list,
    parse_block_header_only,
};
use tokio::{
    io::{AsyncBufReadExt, AsyncWriteExt},
    process::Child,
    sync::{mpsc, oneshot},
    task::JoinSet,
};
use tracing::{info, warn};

use crate::{
    bitset::BitSet,
    llvm::{Llvm, LlvmArgs},
    spool::{DataDir, SpoolEntry},
    store::{
        BINARY_ID, BlockRecord, BlockStatus, ElapsedStats, PatternRecord, PendingCommit, Store,
        pattern_base_key, resolve_pattern_slot,
    },
    witness::{R2Args, WitnessSource},
    worker::{WorkerRequest, WorkerResponse},
};
#[derive(Args, Debug, Clone)]
pub struct BackfillArgs {
    #[clap(long)]
    pub from: Option<u64>,
    #[clap(long)]
    pub to: Option<u64>,
    #[clap(long)]
    pub blocks_file: Option<PathBuf>,
    #[clap(
        long = "rpc-endpoint",
        env = "COVERAGE_REPLAYER_RPC_ENDPOINT",
        value_delimiter = ',',
        required = true
    )]
    pub rpc_endpoints: Vec<String>,
    #[clap(
        long = "witness-endpoint",
        env = "COVERAGE_REPLAYER_WITNESS_ENDPOINT",
        value_delimiter = ',',
        required = true
    )]
    pub witness_endpoints: Vec<String>,
    #[clap(flatten)]
    pub r2: R2Args,
    #[clap(long, env = "COVERAGE_REPLAYER_GENESIS_FILE")]
    pub genesis_file: String,
    #[clap(long, env = "COVERAGE_REPLAYER_DATA_DIR")]
    pub data_dir: PathBuf,
    #[clap(long, env = "COVERAGE_REPLAYER_WORKERS", value_parser = at_least_one())]
    pub workers: Option<usize>,
    #[clap(long, default_value_t = 32, value_parser = at_least_one())]
    pub fetch_concurrency: usize,
    #[clap(long, env = "COVERAGE_REPLAYER_DATA_MAX_CONCURRENT_REQUESTS", default_value_t = 64, value_parser = at_least_one())]
    pub data_max_concurrent_requests: usize,
    #[clap(flatten)]
    pub llvm: LlvmArgs,
    #[clap(long, default_value_t = 600, value_parser = clap::value_parser!(u64).range(1..))]
    pub slow_block_warn_secs: u64,
}
fn at_least_one() -> clap::builder::RangedU64ValueParser<usize> {
    clap::builder::RangedU64ValueParser::new().range(1..)
}
enum Selection {
    Range(RangeInclusive<u64>),
    List(Vec<u64>),
}
impl Selection {
    fn resolve(a: &BackfillArgs) -> Result<Self> {
        match (a.from, a.to, a.blocks_file.as_deref()) {
            (Some(f), Some(t), None) => {
                ensure!(f <= t, "--from must be <= --to");
                Ok(Self::Range(f..=t))
            }
            (None, None, Some(p)) => Ok(Self::List(read_block_list(p)?)),
            (None, None, None) => bail!("pass either --from with --to, or --blocks-file"),
            (_, _, Some(_)) => bail!("--blocks-file cannot be combined with --from/--to"),
            _ => bail!("--from and --to must be given together"),
        }
    }
    fn len(&self) -> u64 {
        match self {
            Self::Range(r) => r.end() - r.start() + 1,
            Self::List(v) => v.len() as u64,
        }
    }
    fn bounds(&self) -> (u64, u64) {
        match self {
            Self::Range(r) => (*r.start(), *r.end()),
            Self::List(v) => (v.first().copied().unwrap_or(0), v.last().copied().unwrap_or(0)),
        }
    }
    fn label(&self) -> String {
        let (lo, hi) = self.bounds();
        match self {
            Self::Range(_) => format!("{lo}..={hi}"),
            Self::List(v) => format!("{} listed blocks ({lo}..={hi})", v.len()),
        }
    }
    fn pending(&self, store: &Store) -> Result<(Vec<RangeInclusive<u64>>, Vec<u64>)> {
        let (mut todo, mut retrying) = (Vec::new(), Vec::new());
        match self {
            Self::Range(r) => {
                let mut next = *r.start();
                store.blocks(r.clone(), |n, rec| {
                    if next < n {
                        todo.push(next..=n - 1);
                    }
                    if rec.status != BlockStatus::Ok {
                        todo.push(n..=n);
                        retrying.push(n);
                    }
                    next = n + 1;
                })?;
                if next <= *r.end() {
                    todo.push(next..=*r.end());
                }
            }
            Self::List(v) => {
                let recs = store.block_records(v)?;
                for &n in v {
                    match recs.get(&n) {
                        Some(r) if r.status == BlockStatus::Ok => {}
                        Some(_) => {
                            todo.push(n..=n);
                            retrying.push(n);
                        }
                        None => todo.push(n..=n),
                    }
                }
            }
        }
        Ok((todo, retrying))
    }
}
static NEXT_WORKER_EPOCH: AtomicU64 = AtomicU64::new(1);
type JudgedMsg = (u64, WorkerResponse, oneshot::Sender<Option<u64>>);
type ArchiveDone = (u64, u64, Result<()>);
pub async fn run(args: BackfillArgs) -> Result<()> {
    let selection = Selection::resolve(&args)?;
    let rpc_cfg = RpcClientConfig {
        data_max_concurrent_requests: Some(args.data_max_concurrent_requests),
        ..Default::default()
    };
    let r2 = args.r2.source(rpc_cfg.rpc_retry)?;
    ensure!(
        crate::profile_rt::is_instrumented_build(),
        "backfill requires the instrumented build (see [profile.coverage] in Cargo.toml)"
    );
    crate::worker::load_chain_spec(&args.genesis_file)?;
    let dirs = Arc::new(DataDir::new(&args.data_dir));
    crate::profile_rt::ensure_literal_profile_dir(&dirs.tmp())?;
    dirs.ensure_layout()?;
    let llvm = args.llvm.resolve()?;
    let universe = llvm.universe();
    info!(binary_id = BINARY_ID, universe, "opening store");
    let store = Store::open(&dirs.store_path(), BINARY_ID, &universe)?;
    let cleared = dirs.clear_leftovers();
    if cleared > 0 {
        info!(cleared, "removed leftover tmp files");
    }
    fn eps(v: &[String]) -> Vec<&str> {
        v.iter().map(String::as_str).collect()
    }
    let client = Arc::new(RpcClient::new_with_config(
        &eps(&args.rpc_endpoints),
        &eps(&args.witness_endpoints),
        rpc_cfg,
        None,
    )?);
    let mut stop = std::pin::pin!(stop_signal());
    let latest = tokio::select! {
        latest = client.get_latest_block_number() => latest,
        signal = &mut stop => bail!("stopped by {signal} before any block was judged"),
    };
    ensure!(
        selection.bounds().1 <= latest,
        "block {} is beyond the chain tip {latest}",
        selection.bounds().1
    );
    let witnesses = Arc::new(WitnessSource::new(client.clone(), r2, latest));
    let (todo, retrying) = selection.pending(&store)?;
    for &n in &retrying {
        let _ = std::fs::remove_file(dirs.spool_entry(n));
    }
    let total: u64 = todo.iter().map(|r| r.end() - r.start() + 1).sum();
    info!(selection = %selection.label(), todo = total, skipped = selection.len() - total, "backfill starting");
    if todo.is_empty() {
        return Ok(());
    }
    let workers = args.workers.unwrap_or_else(|| num_cpus::get().saturating_sub(2).max(1));
    let (dispatch_tx, dispatch_rx) = kanal::bounded_async::<u64>(workers * 2);
    let (judged_tx, mut judged_rx) = mpsc::channel::<JudgedMsg>(workers * 2);
    let (archived_tx, mut archived_rx) = mpsc::channel::<ArchiveDone>(workers * 2);
    let setup = Arc::new(WorkerSetup {
        exe: crate::profile_rt::own_executable()?,
        genesis_file: args.genesis_file.clone(),
        dirs: dirs.clone(),
        llvm,
        warn_after: Duration::from_secs(args.slow_block_warn_secs),
    });
    let mut manager_set = JoinSet::new();
    for id in 0..workers {
        let (rx, tx, atx, s) =
            (dispatch_rx.clone(), judged_tx.clone(), archived_tx.clone(), setup.clone());
        manager_set.spawn(async move { worker_manager(id, rx, tx, atx, s).await });
    }
    drop((dispatch_rx, judged_tx, archived_tx));
    let verified_codes = Arc::new(VerifiedCodes::default());
    let (d2, w2, fc) = (dirs.clone(), witnesses.clone(), args.fetch_concurrency);
    let fetcher = tokio::spawn(async move {
        let mut inflight: JoinSet<u64> = JoinSet::new();
        for n in todo.into_iter().flatten() {
            while inflight.len() >= fc {
                if let Some(done) = inflight.join_next().await {
                    forward_fetched(done, &dispatch_tx).await;
                }
            }
            let (dirs, client, witnesses, vc) =
                (d2.clone(), client.clone(), w2.clone(), verified_codes.clone());
            inflight.spawn(async move {
                let (mut attempt, mut raw_cache) = (0u64, None);
                loop {
                    match fetch_block(&client, &witnesses, &dirs, &vc, n, &mut raw_cache).await {
                        Ok(()) => break n,
                        Err(e) => {
                            attempt += 1;
                            warn!(block = n, attempt, error = %format!("{e:#}"), "fetch failed; retrying in 5s");
                            tokio::time::sleep(Duration::from_secs(5)).await;
                        }
                    }
                }
            });
        }
        while let Some(done) = inflight.join_next().await {
            forward_fetched(done, &dispatch_tx).await;
        }
    });
    let mut judge =
        JudgeState::new(store.counters()?, store.patterns()?, &store, dirs.clone(), total);
    let judged: Result<()> = async {
        let (mut j_open, mut a_open) = (true, true);
        while j_open || a_open {
            tokio::select! {
                outcome = judged_rx.recv(), if j_open => match outcome {
                    Some((ep, resp, atx)) => {
                        let _ = atx.send(judge.ingest(ep, resp)?);
                        while judge.has_batch_room() && let Ok((ep, r, tx)) = judged_rx.try_recv() {
                            let _ = tx.send(judge.ingest(ep, r)?);
                        }
                        judge.maybe_flush_commits()?;
                    }
                    None => { j_open = false; judge.flush_commits()?; }
                },
                done = archived_rx.recv(), if a_open => match done {
                    Some((pk, b, r)) => {
                        judge.finish_archive(pk, b, r)?;
                        while let Ok((pk, b, r)) = archived_rx.try_recv() {
                            judge.finish_archive(pk, b, r)?;
                        }
                        judge.maybe_flush_commits()?;
                    }
                    None => { a_open = false; judge.flush_commits()?; }
                },
                signal = &mut stop => bail!("stopped by {signal} after {} of {total} blocks", judge.processed),
            }
        }
        judge.flush_commits()
    }
    .await;
    let flushed = store.flush();
    if judged.is_err() &&
        let Err(e) = &flushed
    {
        tracing::error!(error = %format!("{e:#}"), "flushing store after abort failed");
    }
    witnesses.log_summary();
    judged?;
    flushed?;
    fetcher.await.ok();
    while manager_set.join_next().await.is_some() {}
    judge.final_summary();
    ensure!(
        judge.processed == total,
        "backfill ended with {} of {total} blocks judged",
        judge.processed
    );
    Ok(())
}
async fn stop_signal() -> &'static str {
    use tokio::signal::unix::{SignalKind, signal};
    let (Ok(mut i), Ok(mut t)) = (signal(SignalKind::interrupt()), signal(SignalKind::terminate()))
    else {
        return std::future::pending().await;
    };
    tokio::select! { _ = i.recv() => "SIGINT", _ = t.recv() => "SIGTERM" }
}
async fn forward_fetched(
    done: std::result::Result<u64, tokio::task::JoinError>,
    tx: &kanal::AsyncSender<u64>,
) {
    match done {
        Ok(n) if tx.send(n).await.is_err() => {
            warn!(block = n, "dispatch queue closed, dropping block")
        }
        Ok(_) => {}
        Err(e) => tracing::error!(error = %e, "fetch task panicked"),
    }
}
async fn fetch_block(
    client: &RpcClient,
    witnesses: &WitnessSource,
    dirs: &DataDir,
    vc: &Arc<VerifiedCodes>,
    n: u64,
    raw_cache: &mut Option<(B256, Bytes)>,
) -> Result<()> {
    let spool_path = dirs.spool_entry(n);
    if spool_path.exists() {
        let p = spool_path.clone();
        match tokio::task::spawn_blocking(move || SpoolEntry::open(&p, n)).await? {
            Ok((_, entry)) => {
                return resolve_missing_codes(client, dirs, vc, entry.code_hashes).await
            }
            Err(e) => {
                warn!(block = n, error = %format!("{e:#}"), "corrupt spool; refetching");
                std::fs::remove_file(&spool_path)?;
            }
        }
    }
    if raw_cache.is_none() {
        let raw_bytes: Bytes = client.get_block_raw_json(n).await.into();
        let pair = tokio::task::spawn_blocking(move || {
            let hdr = parse_block_header_only(&raw_bytes)?;
            ensure!(hdr.number == n, "block {n}: RPC returned block {}", hdr.number);
            ensure!(
                hdr.hash_slow() == hdr.hash,
                "block {n}: header hash mismatch ({:#x})",
                hdr.hash
            );
            Ok::<_, eyre::Report>((hdr.hash, raw_bytes))
        })
        .await??;
        *raw_cache = Some(pair);
    }
    let hash = raw_cache.as_ref().expect("filled").0;
    let (light_witness, _) = witnesses.get(n, hash).await;
    let code_hashes = stateless_core::collect_code_hashes(&light_witness.kvs);
    resolve_missing_codes(client, dirs, vc, code_hashes.clone()).await?;
    let (hash, raw_bytes) = raw_cache.take().expect("filled");
    let (raw_bytes, written) = tokio::task::spawn_blocking(move || {
        let entry = SpoolEntry { block_json: raw_bytes, light_witness, code_hashes };
        let res = entry.write_to(&spool_path);
        (entry.block_json, res)
    })
    .await?;
    if written.is_err() {
        *raw_cache = Some((hash, raw_bytes));
    }
    written
}
#[derive(Default)]
struct VerifiedCodes(Mutex<FxHashSet<B256>>);
impl VerifiedCodes {
    fn unverified(&self, hashes: &[B256]) -> Vec<B256> {
        let v = self.0.lock().expect("verified-codes lock");
        hashes.iter().filter(|h| !v.contains(*h)).copied().collect()
    }
    fn missing(&self, dirs: &DataDir, hashes: &[B256]) -> Vec<B256> {
        let unverified = self.unverified(hashes);
        if unverified.is_empty() {
            return Vec::new();
        }
        let (valid, missing): (Vec<_>, Vec<_>) =
            unverified.into_iter().partition(|h| match std::fs::read(dirs.code_file(h)) {
                Ok(b) if alloy_primitives::keccak256(&b) == *h => true,
                Ok(_) => {
                    warn!(code = %format!("{h:x}"), "corrupt code file; refetching");
                    false
                }
                Err(_) => false,
            });
        if !valid.is_empty() {
            self.remember(valid);
        }
        missing
    }
    fn remember(&self, hashes: impl IntoIterator<Item = B256>) {
        self.0.lock().expect("verified-codes lock").extend(hashes);
    }
}
async fn resolve_missing_codes(
    client: &RpcClient,
    dirs: &DataDir,
    vc: &Arc<VerifiedCodes>,
    hashes: Vec<B256>,
) -> Result<()> {
    let unverified = vc.unverified(&hashes);
    if unverified.is_empty() {
        return Ok(());
    }
    let (d, v) = (dirs.clone(), vc.clone());
    let missing = tokio::task::spawn_blocking(move || v.missing(&d, &unverified)).await?;
    if missing.is_empty() {
        return Ok(());
    }
    let codes = client
        .get_codes(&missing, true)
        .await
        .map_err(|e| eyre::eyre!("fetch {} bytecodes: {e}", missing.len()))?;
    let (d, v) = (dirs.clone(), vc.clone());
    tokio::task::spawn_blocking(move || {
        for (h, code) in codes {
            write_scratch(&d.code_file(&h), &code.original_bytes())?;
            v.remember([h]);
        }
        Ok::<_, eyre::Report>(())
    })
    .await?
}
struct WorkerSetup {
    exe: PathBuf,
    genesis_file: String,
    dirs: Arc<DataDir>,
    llvm: Llvm,
    warn_after: Duration,
}
async fn worker_manager(
    id: usize,
    rx: kanal::AsyncReceiver<u64>,
    tx: mpsc::Sender<JudgedMsg>,
    atx: mpsc::Sender<ArchiveDone>,
    setup: Arc<WorkerSetup>,
) {
    let (mut worker, mut epoch): (Option<WorkerHandle>, u64) = match WorkerHandle::spawn(&setup) {
        Ok(w) => (Some(w), NEXT_WORKER_EPOCH.fetch_add(1, Ordering::Relaxed)),
        Err(_) => (None, 0),
    };
    while let Ok(n) = rx.recv().await {
        let req = WorkerRequest { block: n, archive_pattern: None, compact_repeat: true };
        let mut attempt = 0u64;
        let resp = loop {
            if worker.is_none() {
                match WorkerHandle::spawn(&setup) {
                    Ok(w) => {
                        worker = Some(w);
                        epoch = NEXT_WORKER_EPOCH.fetch_add(1, Ordering::Relaxed);
                    }
                    Err(e) => {
                        warn!(worker = id, error = %format!("{e:#}"), "spawn worker failed; retrying");
                        tokio::time::sleep(Duration::from_secs(1)).await;
                        continue;
                    }
                }
            }
            match worker.as_mut().unwrap().round_trip(&req, setup.warn_after, id).await {
                Ok(resp) => break resp,
                Err(e) => {
                    attempt += 1;
                    warn!(worker = id, block = n, attempt, error = %format!("{e:#}"), "worker died; respawning");
                    if attempt.is_multiple_of(10) {
                        tracing::error!(worker = id, block = n, attempt, spool = %setup.dirs.spool_entry(n).display(), "block crashed worker {attempt} times");
                    }
                    if let Some(mut dead) = worker.take() {
                        let _ = dead.child.kill().await;
                    }
                    tokio::time::sleep(Duration::from_secs(1)).await;
                }
            }
        };
        let (arch_tx, arch_rx) = oneshot::channel();
        if tx.send((epoch, resp, arch_tx)).await.is_err() {
            return;
        }
        if let Ok(Some(pk)) = arch_rx.await {
            let areq = WorkerRequest { block: n, archive_pattern: Some(pk), compact_repeat: false };
            let dump_res = match worker.as_mut() {
                Some(w) => match w.round_trip(&areq, setup.warn_after, id).await {
                    Ok(r) if r.error.is_none() => Ok(()),
                    Ok(r) => {
                        Err(eyre::eyre!("profraw dump failed: {}", r.error.unwrap_or_default()))
                    }
                    Err(e) => {
                        if let Some(mut dead) = worker.take() {
                            let _ = dead.child.kill().await;
                        }
                        Err(e)
                    }
                },
                None => Err(eyre::eyre!("worker missing before archive")),
            };
            match dump_res {
                Ok(()) => {
                    let (dirs, llvm, atx) = (setup.dirs.clone(), setup.llvm.clone(), atx.clone());
                    tokio::spawn(async move {
                        let res = tokio::task::spawn_blocking(move || {
                            let (pr, pd) = (dirs.block_profraw(n), dirs.block_profdata(n));
                            let merged = llvm.merge_sparse(&[&pr], &pd);
                            let _ = std::fs::remove_file(&pr);
                            merged?;
                            let archived = dirs.archive_profile(pk, &pd);
                            let _ = std::fs::remove_file(&pd);
                            archived
                        })
                        .await
                        .unwrap_or_else(|e| Err(eyre::eyre!("archive task panicked: {e}")));
                        let _ = atx.send((pk, n, res)).await;
                    });
                }
                Err(e) => {
                    if atx.send((pk, n, Err(e))).await.is_err() {
                        return
                    }
                }
            }
        }
    }
}
struct WorkerHandle {
    child: Child,
    stdin: tokio::process::ChildStdin,
    stdout: tokio::io::Lines<tokio::io::BufReader<tokio::process::ChildStdout>>,
}
impl WorkerHandle {
    fn spawn(s: &WorkerSetup) -> Result<Self> {
        let mut child = tokio::process::Command::new(&s.exe)
            .env("RAYON_NUM_THREADS", "1")
            .args(["internal-worker", "--genesis-file", &s.genesis_file, "--data-dir"])
            .arg(&s.dirs.root)
            .args(s.llvm.to_args())
            .stdin(std::process::Stdio::piped())
            .stdout(std::process::Stdio::piped())
            .stderr(std::process::Stdio::inherit())
            .kill_on_drop(true)
            .process_group(0)
            .spawn()
            .wrap_err("spawn internal-worker")?;
        let (stdin, stdout) = (child.stdin.take().unwrap(), child.stdout.take().unwrap());
        Ok(Self { child, stdin, stdout: tokio::io::BufReader::new(stdout).lines() })
    }
    async fn round_trip(
        &mut self,
        req: &WorkerRequest,
        warn_after: Duration,
        id: usize,
    ) -> Result<WorkerResponse> {
        let mut line = serde_json::to_string(req)?;
        line.push('\n');
        self.stdin.write_all(line.as_bytes()).await?;
        self.stdin.flush().await?;
        let started = Instant::now();
        let frame = loop {
            match tokio::time::timeout(warn_after, self.stdout.next_line()).await {
                Err(_) => warn!(
                    worker = id,
                    block = req.block,
                    running_secs = started.elapsed().as_secs(),
                    "block still executing"
                ),
                Ok(next) => break next?.ok_or_else(|| eyre::eyre!("worker closed stdout"))?,
            }
        };
        let resp: WorkerResponse = serde_json::from_str(&frame).wrap_err_with(|| {
            format!("malformed worker frame: {}", frame.chars().take(200).collect::<String>())
        })?;
        ensure!(resp.block == req.block, "response for wrong block");
        Ok(resp)
    }
}
struct JudgeState<'a> {
    store: &'a Store,
    dirs: Arc<DataDir>,
    counters: FxHashMap<u64, u32>,
    patterns: FxHashMap<u64, PatternRecord>,
    known_by_base: FxHashMap<u64, (u64, Vec<u64>)>,
    worker_refs: FxHashMap<(u64, u64), u64>,
    undominated: Vec<u64>,
    archiving: FxHashMap<u64, Vec<PendingCommit>>,
    pending_commits: Vec<PendingCommit>,
    processed: u64,
    total: u64,
    new_patterns: u64,
    started: Instant,
    last_flush: Instant,
    elapsed_ok_ms: ElapsedStats,
}
impl<'a> JudgeState<'a> {
    fn new(
        counters: FxHashMap<u64, u32>,
        patterns: FxHashMap<u64, PatternRecord>,
        store: &'a Store,
        dirs: Arc<DataDir>,
        total: u64,
    ) -> Self {
        let undominated = crate::setcover::antichain(&patterns);
        info!(universe = counters.len(), known_patterns = patterns.len(), "judge state restored");
        let now = Instant::now();
        Self {
            store,
            dirs,
            counters,
            patterns,
            known_by_base: FxHashMap::default(),
            worker_refs: FxHashMap::default(),
            undominated,
            archiving: FxHashMap::default(),
            pending_commits: Vec::with_capacity(64),
            processed: 0,
            total,
            new_patterns: 0,
            started: now,
            last_flush: now,
            elapsed_ok_ms: ElapsedStats::default(),
        }
    }
    fn ingest(&mut self, epoch: u64, resp: WorkerResponse) -> Result<Option<u64>> {
        self.processed += 1;
        if let Some((status, msg)) = resp
            .error
            .as_ref()
            .map(|e| (BlockStatus::Error, format!("block {} failed to replay: {e}", resp.block)))
            .or_else(|| {
                resp.divergence.as_ref().map(|d| {
                    (
                        BlockStatus::Divergent,
                        format!("SANITY FAILURE at block {} ({d})", resp.block),
                    )
                })
            })
        {
            self.flush_commits()?;
            let c = PendingCommit {
                block: resp.block,
                record: block_record(&resp, status, None),
                new_counters: Vec::new(),
                pattern_key: None,
            };
            self.store.commit_batch(&[c], &self.patterns)?;
            bail!(
                "{msg} — ABORTING (spool kept at {})",
                self.dirs.spool_entry(resp.block).display()
            );
        }
        let need_archive = self.ingest_ok(epoch, resp)?;
        if self.processed.is_multiple_of(25) || self.processed == self.total {
            let rate = self.processed as f64 / self.started.elapsed().as_secs_f64().max(0.001);
            let eta = (self.total.saturating_sub(self.processed)) as f64 / rate.max(0.001);
            info!(processed = self.processed, total = self.total, patterns = self.patterns.len(), universe = self.counters.len(), rate = %format!("{rate:.1}/s"), eta = %format!("{eta:.0}s"), "progress");
        }
        Ok(need_archive)
    }
    fn ingest_ok(&mut self, epoch: u64, resp: WorkerResponse) -> Result<Option<u64>> {
        self.elapsed_ok_ms.record(resp.elapsed_ms);
        let (mut new_counters, mut req_archive) = (Vec::new(), None);
        let key = if let Some(base) = resp.counters_ref {
            let k = *self
                .worker_refs
                .get(&(epoch, base))
                .ok_or_else(|| eyre::eyre!("unknown counters_ref {base:016x}"))?;
            self.patterns.get_mut(&k).expect("known").absorb_hit(resp.block, resp.replay_ms);
            k
        } else {
            let base = pattern_base_key(&resp.counters);
            if let Some(&(k, _)) =
                self.known_by_base.get(&base).filter(|(_, ids)| *ids == resp.counters)
            {
                self.patterns.get_mut(&k).expect("known").absorb_hit(resp.block, resp.replay_ms);
                self.worker_refs.entry((epoch, base)).or_insert(k);
                k
            } else {
                let mut dense = Vec::with_capacity(resp.counters.len());
                for &id in &resp.counters {
                    let next = self.counters.len() as u32;
                    dense.push(*self.counters.entry(id).or_insert_with(|| {
                        new_counters.push((id, next));
                        next
                    }));
                }
                let rec = PatternRecord::first_seen(
                    BitSet::from_indices(dense),
                    resp.block,
                    resp.replay_ms,
                );
                let (k, occ) = resolve_pattern_slot(&self.patterns, &resp.counters, &rec.bitmap);
                if occ {
                    self.patterns
                        .get_mut(&k)
                        .expect("occupied")
                        .absorb_hit(resp.block, resp.replay_ms);
                } else {
                    let dom = self.undominated.iter().any(|u| self.patterns[u].dominates(&rec));
                    self.new_patterns += 1;
                    info!(block = resp.block, pattern = %format!("{k:016x}"), bits = rec.bits, universe = self.counters.len(), "NEW coverage pattern");
                    if !dom {
                        if resp.profile_on_disk {
                            self.dirs.archive_profile(k, &self.dirs.block_profdata(resp.block))?;
                        } else {
                            self.archiving.entry(k).or_default();
                            req_archive = Some(k);
                        }
                        let pats = &self.patterns;
                        self.undominated.retain(|u| !rec.dominates(&pats[u]));
                        self.undominated.push(k);
                    }
                    self.patterns.insert(k, rec);
                }
                self.worker_refs.entry((epoch, base)).or_insert(k);
                self.known_by_base.entry(base).or_insert_with(|| (k, resp.counters.clone()));
                k
            }
        };
        if resp.profile_on_disk {
            let _ = std::fs::remove_file(self.dirs.block_profdata(resp.block));
        }
        let c = PendingCommit {
            block: resp.block,
            record: block_record(&resp, BlockStatus::Ok, Some(key)),
            new_counters,
            pattern_key: Some(key),
        };
        if let Some(held) = self.archiving.get_mut(&key) {
            held.push(c);
        } else {
            self.pending_commits.push(c);
        }
        Ok(req_archive)
    }
    fn finish_archive(&mut self, pk: u64, block: u64, res: Result<()>) -> Result<()> {
        res.wrap_err_with(|| format!("archive profile for pattern {pk:016x} block {block}"))?;
        if let Some(held) = self.archiving.remove(&pk) {
            self.pending_commits.extend(held);
        }
        Ok(())
    }
    fn has_batch_room(&self) -> bool {
        self.pending_commits.len() < 64
    }
    fn maybe_flush_commits(&mut self) -> Result<()> {
        if self.pending_commits.len() >= 64 ||
            (!self.pending_commits.is_empty() &&
                self.last_flush.elapsed() >= Duration::from_millis(250))
        {
            self.flush_commits()?;
        }
        Ok(())
    }
    fn flush_commits(&mut self) -> Result<()> {
        if self.pending_commits.is_empty() {
            return Ok(());
        }
        self.store.commit_batch(&self.pending_commits, &self.patterns)?;
        for item in self.pending_commits.drain(..) {
            let _ = std::fs::remove_file(self.dirs.spool_entry(item.block));
        }
        self.last_flush = Instant::now();
        Ok(())
    }
    fn final_summary(&self) {
        info!(processed = self.processed, new_patterns = self.new_patterns, total_patterns = self.patterns.len(), universe_counters = self.counters.len(), elapsed = %format!("{:.1}s", self.started.elapsed().as_secs_f64()), "backfill finished");
        if let Some((avg, p50, p95, max)) = self.elapsed_ok_ms.summary() {
            info!(blocks = self.elapsed_ok_ms.blocks(), avg_ms = %format!("{avg:.0}"), p50_ms = p50, p95_ms = p95, max_ms = max, "per-block worker time");
        }
    }
}
fn block_record(r: &WorkerResponse, status: BlockStatus, pattern_key: Option<u64>) -> BlockRecord {
    BlockRecord {
        hash: r.block_hash,
        status,
        pattern_key,
        gas_used: r.gas_used,
        tx_count: r.tx_count,
        elapsed_ms: r.elapsed_ms,
        error: r.error.clone(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::store::{pattern_base_key, test_support::temp_store};
    #[derive(clap::Parser)]
    struct TestCli {
        #[clap(flatten)]
        args: BackfillArgs,
    }
    fn parse(extra: &[&str]) -> Result<BackfillArgs> {
        let base = ["backfill", "--rpc-endpoint", "http://r", "--witness-endpoint", "http://w", "--genesis-file", "/g.json", "--data-dir", "/d"];
        <TestCli as clap::Parser>::try_parse_from(base.iter().chain(extra))
            .map(|c| c.args)
            .map_err(|e| eyre::eyre!("{e}"))
    }
    fn resp(block: u64, counters: Vec<u64>, replay_ms: u64, profile_on_disk: bool) -> WorkerResponse {
        WorkerResponse {
            block, block_hash: B256::repeat_byte(7), counters, replay_ms,
            elapsed_ms: replay_ms + 10, tx_count: 1, gas_used: 21000, profile_on_disk,
            ..Default::default()
        }
    }
    #[test]
    fn cli_selection_pending_and_code_verification() {
        let dir = tempfile::tempdir().unwrap();
        let list = dir.path().join("pool.txt");
        std::fs::write(&list, "# hdr\n500\n7\n42\n").unwrap();
        let lp = list.to_str().unwrap();
        for bad in [&[][..], &["--from", "1"], &["--from", "1", "--to", "9", "--blocks-file", lp], &["--from", "9", "--to", "1"]] {
            assert!(Selection::resolve(&parse(bad).unwrap()).is_err());
        }
        let r = Selection::resolve(&parse(&["--from", "7", "--to", "500"]).unwrap()).unwrap();
        assert_eq!((r.bounds(), r.len(), r.label()), ((7, 500), 494, "7..=500".into()));
        let l = Selection::resolve(&parse(&["--blocks-file", lp]).unwrap()).unwrap();
        assert_eq!((l.bounds(), l.len()), ((7, 500), 3));
        assert_eq!(parse(&[]).unwrap().data_max_concurrent_requests, 64);
        for flag in ["--workers", "--fetch-concurrency", "--data-max-concurrent-requests", "--slow-block-warn-secs"] {
            assert!(parse(&[flag, "0"]).is_err() && parse(&[flag, "1"]).is_ok());
        }
        let (_tmp, dirs, store) = temp_store();
        let batch: Vec<_> = [(11, BlockStatus::Ok), (12, BlockStatus::Error), (14, BlockStatus::Ok), (15, BlockStatus::Divergent)]
            .into_iter()
            .map(|(block, st)| PendingCommit { block, record: crate::store::test_support::block(st, None), new_counters: Vec::new(), pattern_key: None })
            .collect();
        store.commit_batch(&batch, &FxHashMap::default()).unwrap();
        let (todo, retrying) = Selection::Range(10..=16).pending(&store).unwrap();
        assert_eq!((todo.into_iter().flatten().collect::<Vec<_>>(), retrying), (vec![10, 12, 13, 15, 16], vec![12, 15]));
        let bytes = b"\x60\x80\x60\x40".to_vec();
        let (good, absent) = (alloy_primitives::keccak256(&bytes), B256::repeat_byte(9));
        std::fs::write(dirs.code_file(&good), &bytes).unwrap();
        let verified = VerifiedCodes::default();
        assert_eq!(verified.missing(&dirs, &[good, absent]), vec![absent]);
        std::fs::write(dirs.code_file(&good), b"torn").unwrap();
        assert!(verified.missing(&dirs, &[good]).is_empty());
        assert_eq!(VerifiedCodes::default().missing(&dirs, &[good]), vec![good]);
        assert!(dirs.code_file(&good).exists());
    }
    #[test]
    fn judge_dedup_antichain_deferred_archive_and_fail_stop() {
        let (_tmp, dirs, store) = temp_store();
        let counters = [(1u64, 0u32), (2, 1), (3, 2)].into_iter().collect();
        let mut judge = JudgeState::new(counters, FxHashMap::default(), &store, dirs.clone(), 10);
        let k123 = pattern_base_key(&[1, 2, 3]);
        assert_eq!(judge.ingest(1, resp(100, vec![1, 2, 3], 500, false)).unwrap(), Some(k123));
        judge.flush_commits().unwrap();
        assert!(store.patterns().unwrap().is_empty());
        judge.finish_archive(k123, 100, Ok(())).unwrap();
        judge.flush_commits().unwrap();
        assert!(store.patterns().unwrap().contains_key(&k123));
        let mut compact = resp(200, Vec::new(), 300, false);
        compact.counters_ref = Some(k123);
        assert_eq!(judge.ingest(1, compact).unwrap(), None);
        assert_eq!(
            (judge.patterns[&k123].representative, judge.patterns[&k123].hit_count),
            (200, 2)
        );
        assert_eq!(judge.ingest(1, resp(201, vec![1, 2], 100, false)).unwrap(), None);
        assert!(!dirs.archived_profile(pattern_base_key(&[1, 2])).exists());
        std::fs::write(dirs.block_profdata(300), b"sparse").unwrap();
        assert_eq!(judge.ingest(1, resp(300, vec![1, 2, 3, 4], 100, true)).unwrap(), None);
        assert!(dirs.archived_profile(pattern_base_key(&[1, 2, 3, 4])).exists());
        assert_eq!(judge.undominated, vec![pattern_base_key(&[1, 2, 3, 4])]);
        let mut bad = resp(400, vec![1], 10, false);
        bad.error = Some("boom".into());
        assert!(judge.ingest(1, bad).is_err());
        assert_eq!(store.block_records(&[400]).unwrap()[&400].status, BlockStatus::Error);
        let mut div = resp(401, vec![1], 10, false);
        div.divergence = Some("gas mismatch".into());
        assert!(judge.ingest(1, div).is_err());
        assert_eq!(store.block_records(&[401]).unwrap()[&401].status, BlockStatus::Divergent);
    }
}
