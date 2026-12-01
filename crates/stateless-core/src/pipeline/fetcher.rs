//! Fetcher stage: parallel block fetching with bounded windowing.

use std::{
    collections::{HashMap, HashSet},
    sync::Arc,
    time::Instant,
};

use eyre::Result;
use tokio::task::{Id, JoinSet};
use tokio_util::sync::CancellationToken;
use tracing::{Instrument, debug, error, info, info_span, warn};

use crate::pipeline::{config::PipelineConfig, traits::BlockFetcher};

/// Outcome of awaiting the next completed task from [`FetcherState`].
enum FetchCompletion<T> {
    Succeeded { block_number: u64, item: T },
    Failed { block_number: u64, error: eyre::Report },
    Panicked { block_number: Option<u64>, error: tokio::task::JoinError },
}

/// Invariant: every block in `[base_block, next_block)` is in exactly one of
/// `in_flight`, `sent`, or `failed`. All mutations go through the methods below.
struct FetcherState<F: BlockFetcher> {
    /// Lowest block not yet sent downstream.
    base_block: u64,
    /// Next block to spawn fresh.
    next_block: u64,
    tasks: JoinSet<(u64, Result<F::Output>)>,
    /// In-flight block → its task id. Keyed by block so the per-completion paths
    /// (`recover_gaps`, success, failure) are O(1); the id exists only to map a panicked
    /// task's `JoinError` (which carries nothing else) back to its block, a scan on that
    /// rare path.
    in_flight: HashMap<u64, Id>,
    /// Successful blocks, waiting for `base_block` to catch up.
    sent: HashSet<u64>,
    /// Blocks awaiting retry. The RPC client retries transient errors internally, so failures
    /// bubbling up here are rare (integrity-check failures from corrupt providers). Re-enqueue
    /// without delay — a retry that rotates round-robin to a different provider will succeed.
    failed: HashSet<u64>,
}

impl<F: BlockFetcher> FetcherState<F> {
    fn new(start_block: u64) -> Self {
        Self {
            base_block: start_block,
            next_block: start_block,
            tasks: JoinSet::new(),
            in_flight: HashMap::new(),
            sent: HashSet::new(),
            failed: HashSet::new(),
        }
    }

    fn in_flight_len(&self) -> usize {
        self.tasks.len()
    }

    fn window_exhausted(&self, tip: u64) -> bool {
        self.next_block > tip
    }

    /// Width of the outstanding fetch window — the memory bound for `sent` + in-flight + failed.
    fn window_width(&self) -> u64 {
        self.next_block - self.base_block
    }

    fn target_reached(&self, target: Option<u64>) -> bool {
        target.is_some_and(|t| self.base_block > t)
    }

    fn next_past_target(&self, target: Option<u64>) -> bool {
        target.is_some_and(|t| self.next_block > t)
    }

    fn spawn(&mut self, fetcher: &Arc<F>, bn: u64) {
        let fetcher = fetcher.clone();
        let span = info_span!("fetch_block", block_number = bn);
        let handle =
            self.tasks.spawn(async move { (bn, fetcher.fetch(bn).await) }.instrument(span));
        self.in_flight.insert(bn, handle.id());
    }

    fn spawn_next(&mut self, fetcher: &Arc<F>) {
        let bn = self.next_block;
        self.spawn(fetcher, bn);
        self.next_block += 1;
    }

    /// Pops a failed block for immediate re-spawn.
    fn pop_failed(&mut self) -> Option<u64> {
        let bn = *self.failed.iter().next()?;
        self.failed.remove(&bn);
        Some(bn)
    }

    fn on_success(&mut self, bn: u64) {
        self.in_flight.remove(&bn);
        self.sent.insert(bn);
    }

    fn on_failure(&mut self, bn: u64) {
        self.in_flight.remove(&bn);
        self.failed.insert(bn);
    }

    /// Re-enqueues the panicked task's block, found by scanning `in_flight` for its id.
    /// Returns `None` if the id is unknown (shouldn't happen — `recover_gaps` would pick
    /// the block up).
    fn on_panic(&mut self, id: Id) -> Option<u64> {
        let bn = self.in_flight.iter().find_map(|(&bn, &task)| (task == id).then_some(bn))?;
        self.in_flight.remove(&bn);
        self.failed.insert(bn);
        Some(bn)
    }

    /// Drains the contiguous-sent prefix starting at `base_block`. In steady state this
    /// keeps `sent` around `max_in_flight`; if `base_block` stalls on a persistently-
    /// failing block, `sent` grows until the spawn-window cap (see `block_fetcher`) stops
    /// further enqueues.
    fn advance_base(&mut self) {
        while self.sent.remove(&self.base_block) {
            self.base_block += 1;
        }
    }

    /// Awaits the next completed fetch task and updates `in_flight` / `sent` / `failed`.
    ///
    /// Cancel-safe: `JoinSet::join_next_with_id` does not mutate state until a task resolves.
    async fn join_next(&mut self) -> Option<FetchCompletion<F::Output>> {
        match self.tasks.join_next_with_id().await? {
            Ok((_, (block_number, Ok(item)))) => {
                self.on_success(block_number);
                Some(FetchCompletion::Succeeded { block_number, item })
            }
            Ok((_, (block_number, Err(error)))) => {
                self.on_failure(block_number);
                Some(FetchCompletion::Failed { block_number, error })
            }
            Err(error) => {
                let block_number = self.on_panic(error.id());
                Some(FetchCompletion::Panicked { block_number, error })
            }
        }
    }

    /// Defense in depth: re-enqueue any block in `[base_block, next_block)` that slipped
    /// out of all three tracking sets. No-op under correct bookkeeping; returns the
    /// number recovered so the caller can surface a bookkeeping bug via `warn!`.
    fn recover_gaps(&mut self) -> usize {
        let mut recovered = 0;
        for bn in self.base_block..self.next_block {
            if !self.sent.contains(&bn) &&
                !self.failed.contains(&bn) &&
                !self.in_flight.contains_key(&bn)
            {
                self.failed.insert(bn);
                recovered += 1;
            }
        }
        recovered
    }
}

/// Cached chain tip with rate-limited refresh.
///
/// The RPC client retries `latest_block_number()` internally on failure, so this tracker
/// only caches the result and rate-limits the refresh cadence.
struct TipTracker {
    /// `None` forces a refresh (also keeps `start_block == 0` correct vs. a `0` sentinel).
    latest: Option<u64>,
    /// Rate-limits `latest_block_number()` calls (otherwise every fetcher iteration would
    /// trigger one when caught up).
    last_refresh: Instant,
}

impl TipTracker {
    fn new(poll_interval: std::time::Duration) -> Self {
        Self { latest: None, last_refresh: Instant::now() - poll_interval }
    }

    fn value(&self) -> Option<u64> {
        self.latest
    }

    fn refresh_due(&self, poll_interval: std::time::Duration) -> bool {
        self.last_refresh.elapsed() >= poll_interval
    }

    fn set(&mut self, value: u64) {
        self.latest = Some(value);
        self.last_refresh = Instant::now();
    }
}

/// Continuously fetches blocks and streams them through a channel.
///
/// Spawns [`BlockFetcher::fetch`] calls onto a bounded [`JoinSet`] and forwards each result
/// downstream as it completes — so a slow fetch does not delay faster ones in the same window.
/// Results arrive out-of-order; the chain advancer reorders them via its `BTreeMap` buffer.
/// Provides backpressure via the bounded output channel.
///
/// Transient RPC errors are absorbed inside the RPC client (it retries rounds of
/// all providers indefinitely with round-level exponential backoff). The only errors that
/// surface here are deterministic ones — integrity-check failures from a corrupt provider
/// response. The fetcher re-enqueues those; the retry goes through the same round-robin and
/// normally picks up from a healthy provider on the next attempt.
pub async fn block_fetcher<F: BlockFetcher>(
    fetcher: Arc<F>,
    tx: kanal::Sender<F::Output>,
    start_block: u64,
    config: Arc<PipelineConfig>,
    shutdown: CancellationToken,
) -> Result<()> {
    let tx = tx.to_async();
    let max_in_flight = config.fetcher_max_in_flight();
    let max_window = config.fetch_window();
    let tip_buffer = config.tip_buffer;
    info!(start_block, max_in_flight, max_window, tip_buffer, "Starting");

    let mut state = FetcherState::<F>::new(start_block);
    let mut tip = TipTracker::new(config.poll_interval);

    loop {
        if shutdown.is_cancelled() {
            info!("Shutting down gracefully");
            return Ok(());
        }

        if state.target_reached(config.sync_target) {
            info!(target = ?config.sync_target, "Reached sync target, stopping");
            return Ok(());
        }

        // Refresh tip only when we've run past the usable ceiling AND `poll_interval` has
        // elapsed. The usable ceiling is `tip - tip_buffer`; otherwise a fresh tip that's
        // still within the buffer would stall refresh forever.
        let window_exhausted =
            tip.value().is_none_or(|c| state.window_exhausted(c.saturating_sub(tip_buffer)));
        if window_exhausted && tip.refresh_due(config.poll_interval) {
            // RPC client retries internally; this call only fails on a cancelled shutdown.
            match fetcher.latest_block_number().await {
                Ok(n) => tip.set(n),
                Err(e) => {
                    warn!(error = %e, "latest_block_number failed (aborted/shutdown?)");
                    tokio::select! {
                        _ = tokio::time::sleep(config.poll_interval) => {}
                        _ = shutdown.cancelled() => return Ok(()),
                    }
                    continue;
                }
            }
        }
        // No tip yet — can't proceed.
        let Some(chain_latest) = tip.value() else {
            tokio::select! {
                _ = tokio::time::sleep(config.poll_interval) => {}
                _ = shutdown.cancelled() => return Ok(()),
            }
            continue;
        };
        let spawn_ceiling = chain_latest.saturating_sub(tip_buffer);

        // Retry failed blocks first, then fill remaining slots with fresh ones (bounded
        // by window cap so a stalled block can't grow the collections indefinitely).
        while state.in_flight_len() < max_in_flight &&
            let Some(bn) = state.pop_failed()
        {
            state.spawn(&fetcher, bn);
        }
        while state.in_flight_len() < max_in_flight &&
            !state.window_exhausted(spawn_ceiling) &&
            state.window_width() < max_window &&
            !state.next_past_target(config.sync_target)
        {
            state.spawn_next(&fetcher);
        }

        if state.in_flight_len() == 0 {
            // Caught up — wait for chain to advance.
            tokio::select! {
                _ = tokio::time::sleep(config.poll_interval) => {}
                _ = shutdown.cancelled() => return Ok(()),
            }
            continue;
        }

        let joined = tokio::select! {
            r = state.join_next() => r,
            _ = shutdown.cancelled() => return Ok(()),
        };

        match joined {
            Some(FetchCompletion::Succeeded { block_number: bn, item }) => {
                if tx.send(item).await.is_err() {
                    info!("Channel closed, stopping");
                    return Ok(());
                }
                debug!(block_number = bn, "Block sent to pipeline");
            }
            Some(FetchCompletion::Failed { block_number: bn, error: e }) => {
                // RPC client handles transient errors; anything here is deterministic
                // (integrity check fails, etc.). Already re-enqueued — next attempt
                // rotates round-robin to a different provider.
                warn!(block_number = bn, error = %e, "Block fetch failed, re-enqueueing");
            }
            Some(FetchCompletion::Panicked { block_number: Some(bn), error: join_err }) => {
                error!(block_number = bn, error = %join_err, "Fetch task panicked, re-enqueueing");
            }
            Some(FetchCompletion::Panicked { block_number: None, error: join_err }) => {
                error!(error = %join_err, "Fetch task panicked with unknown task id");
            }
            None => {
                // JoinSet drained unexpectedly — tolerable; loop will refill.
            }
        }

        state.advance_base();
        let recovered = state.recover_gaps();
        if recovered > 0 {
            warn!(recovered, "Recovered gap blocks — bookkeeping bug");
        }
    }
}

#[cfg(test)]
mod tests {
    use alloy_primitives::BlockHash;
    use eyre::{Result, bail};
    use tokio::task::JoinSet;

    use super::*;
    use crate::db::BlockMeta;

    struct StubFetcher;

    impl BlockFetcher for StubFetcher {
        type Output = ();
        async fn fetch(&self, _: u64) -> Result<()> {
            bail!("unused")
        }
        async fn latest_block_number(&self) -> Result<u64> {
            bail!("unused")
        }
        async fn block_hash(&self, _: u64) -> Result<BlockHash> {
            bail!("unused")
        }
        async fn latest_block_meta(&self) -> Result<BlockMeta> {
            bail!("unused")
        }
    }

    /// Spawns a dummy task so we can obtain a real `task::Id` to record in `in_flight`,
    /// as the fetcher does for a task that came out of the `JoinSet`.
    async fn fresh_task_id(tasks: &mut JoinSet<(u64, Result<()>)>, bn: u64) -> Id {
        let handle = tasks.spawn(async move { (bn, Ok(())) });
        handle.id()
    }

    #[tokio::test]
    async fn on_failure_re_enqueues_for_immediate_retry() {
        let mut state = FetcherState::<StubFetcher>::new(100);
        let id = fresh_task_id(&mut state.tasks, 100).await;
        state.in_flight.insert(100, id);

        state.on_failure(100);
        assert!(state.failed.contains(&100));
        assert!(!state.in_flight.contains_key(&100));

        assert_eq!(state.pop_failed(), Some(100));
        assert!(!state.failed.contains(&100));
    }

    /// `recover_gaps` must re-enqueue any block in `[base_block, next_block)` that
    /// slipped out of all three tracking sets — a bookkeeping bug that would otherwise
    /// stall `base_block` permanently.
    #[tokio::test]
    async fn recover_gaps_re_enqueues_missing_blocks() {
        let mut state = FetcherState::<StubFetcher>::new(100);
        // Pretend we've spawned blocks 100..104 but lost 101 and 103 from all tracking sets.
        state.next_block = 104;
        state.sent.insert(100);
        state.sent.insert(102);
        // 101 and 103 are deliberately absent.

        let recovered = state.recover_gaps();
        assert_eq!(recovered, 2, "both gaps must be recovered");
        assert!(state.failed.contains(&101));
        assert!(state.failed.contains(&103));

        // Idempotent: a second call with nothing missing recovers zero.
        let again = state.recover_gaps();
        assert_eq!(again, 0);
    }

    #[tokio::test]
    async fn recover_gaps_noop_when_bookkeeping_correct() {
        let mut state = FetcherState::<StubFetcher>::new(100);
        state.next_block = 103;
        state.sent.insert(100);
        let id = fresh_task_id(&mut state.tasks, 101).await;
        state.in_flight.insert(101, id);
        state.failed.insert(102);

        assert_eq!(state.recover_gaps(), 0);
    }

    /// `on_panic` maps the panicked task's id back to its block number and re-enqueues
    /// it as failed. Unknown ids return `None` (and the block would be picked up by
    /// `recover_gaps` as defense in depth).
    #[tokio::test]
    async fn on_panic_re_enqueues_known_task() {
        let mut state = FetcherState::<StubFetcher>::new(100);
        let id = fresh_task_id(&mut state.tasks, 100).await;
        state.in_flight.insert(100, id);

        let bn = state.on_panic(id);
        assert_eq!(bn, Some(100));
        assert!(state.failed.contains(&100));
        assert!(!state.in_flight.contains_key(&100));
    }

    #[tokio::test]
    async fn on_panic_unknown_id_returns_none() {
        // An id that was never recorded in `in_flight` — e.g. a stale id from a prior
        // cycle. `on_panic` must not touch any state in that case.
        let mut state = FetcherState::<StubFetcher>::new(100);
        let id = fresh_task_id(&mut state.tasks, 100).await;
        // Note: we did NOT populate in_flight with this id.
        assert!(state.on_panic(id).is_none());
        assert!(state.failed.is_empty());
    }
}
