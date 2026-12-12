//! Fetcher stage: parallel block fetching with bounded in-flight windowing.
use std::{
    collections::{HashMap, HashSet},
    sync::Arc,
    time::Instant,
};

use eyre::Result;
use tokio::task::{Id, JoinSet};
use tokio_util::sync::CancellationToken;
use tracing::{Instrument, debug, error, info, info_span, warn};

use crate::pipeline::{BlockFetcher, PipelineConfig};
struct FetcherState<F: BlockFetcher> {
    base_block: u64,
    next_block: u64,
    tasks: JoinSet<(u64, Result<F::Output>)>,
    in_flight: HashMap<u64, Id>,
    sent: HashSet<u64>,
    failed: HashSet<u64>,
}
impl<F: BlockFetcher> FetcherState<F> {
    fn new(start: u64) -> Self {
        Self {
            base_block: start,
            next_block: start,
            tasks: JoinSet::new(),
            in_flight: HashMap::new(),
            sent: HashSet::new(),
            failed: HashSet::new(),
        }
    }
    fn spawn(&mut self, fetcher: &Arc<F>, bn: u64) {
        let f = fetcher.clone();
        let h = self.tasks.spawn(
            async move { (bn, f.fetch(bn).await) }
                .instrument(info_span!("fetch_block", block_number = bn)),
        );
        self.in_flight.insert(bn, h.id());
    }
    fn pop_failed(&mut self) -> Option<u64> {
        let bn = *self.failed.iter().next()?;
        self.failed.remove(&bn);
        Some(bn)
    }
    fn on_failure(&mut self, bn: u64) {
        self.in_flight.remove(&bn);
        self.failed.insert(bn);
    }
    fn on_panic(&mut self, id: Id) -> Option<u64> {
        let bn = self.in_flight.iter().find_map(|(&bn, &t)| (t == id).then_some(bn))?;
        self.on_failure(bn);
        Some(bn)
    }
    fn fill(
        &mut self,
        fetcher: &Arc<F>,
        max_in_flight: usize,
        ceiling: u64,
        max_window: u64,
        target: Option<u64>,
    ) {
        while self.tasks.len() < max_in_flight &&
            let Some(bn) = self.pop_failed()
        {
            self.spawn(fetcher, bn);
        }
        while self.tasks.len() < max_in_flight &&
            self.next_block <= ceiling &&
            self.next_block - self.base_block < max_window &&
            !target.is_some_and(|t| self.next_block > t)
        {
            let bn = self.next_block;
            self.next_block += 1;
            self.spawn(fetcher, bn);
        }
    }
    fn advance_and_recover(&mut self) -> usize {
        while self.sent.remove(&self.base_block) {
            self.base_block += 1;
        }
        let mut n = 0;
        for bn in self.base_block..self.next_block {
            if !self.sent.contains(&bn) &&
                !self.failed.contains(&bn) &&
                !self.in_flight.contains_key(&bn)
            {
                self.failed.insert(bn);
                n += 1;
            }
        }
        n
    }
    async fn join_next(
        &mut self,
    ) -> Option<Result<(u64, F::Output), (Option<u64>, bool, eyre::Report)>> {
        match self.tasks.join_next_with_id().await? {
            Ok((_, (bn, Ok(item)))) => {
                self.in_flight.remove(&bn);
                self.sent.insert(bn);
                Some(Ok((bn, item)))
            }
            Ok((_, (bn, Err(e)))) => {
                self.on_failure(bn);
                Some(Err((Some(bn), false, e)))
            }
            Err(e) => Some(Err((self.on_panic(e.id()), true, e.into()))),
        }
    }
    fn done(&self, target: Option<u64>) -> bool {
        target.is_some_and(|t| self.base_block > t)
    }
    fn exhausted(&self, latest: Option<u64>, buf: u64) -> bool {
        latest.is_none_or(|c| self.next_block > c.saturating_sub(buf))
    }
    fn is_idle(&self) -> bool {
        self.tasks.is_empty()
    }
}
pub async fn block_fetcher<F: BlockFetcher>(
    fetcher: Arc<F>,
    tx: kanal::Sender<F::Output>,
    start_block: u64,
    config: Arc<PipelineConfig>,
    shutdown: CancellationToken,
) -> Result<()> {
    let tx = tx.to_async();
    let (max_in_flight, max_window, tip_buffer) =
        (config.fetcher_max_in_flight(), config.fetch_window(), config.tip_buffer);
    info!(start_block, max_in_flight, max_window, tip_buffer, "Starting");
    let (mut state, mut latest, mut last_refresh) =
        (FetcherState::<F>::new(start_block), None, Instant::now() - config.poll_interval);
    let sleep_or_cancel = async |dur| {
        tokio::select! { _ = tokio::time::sleep(dur) => false, _ = shutdown.cancelled() => true }
    };
    loop {
        if shutdown.is_cancelled() {
            info!("Shutting down gracefully");
            return Ok(());
        }
        if state.done(config.sync_target) {
            info!(target = ?config.sync_target, "Reached sync target, stopping");
            return Ok(());
        }
        if state.exhausted(latest, tip_buffer) && last_refresh.elapsed() >= config.poll_interval {
            match fetcher.latest_block_number().await {
                Ok(n) => (latest, last_refresh) = (Some(n), Instant::now()),
                Err(e) => {
                    warn!(error = %e, "latest_block_number failed");
                    if sleep_or_cancel(config.poll_interval).await {
                        return Ok(());
                    }
                    continue;
                }
            }
        }
        let Some(chain_latest) = latest else {
            if sleep_or_cancel(config.poll_interval).await {
                return Ok(());
            }
            continue;
        };
        state.fill(
            &fetcher,
            max_in_flight,
            chain_latest.saturating_sub(tip_buffer),
            max_window,
            config.sync_target,
        );
        if state.is_idle() {
            if sleep_or_cancel(config.poll_interval).await {
                return Ok(());
            }
            continue;
        }
        let joined = tokio::select! { r = state.join_next() => r, _ = shutdown.cancelled() => return Ok(()) };
        match joined {
            Some(Ok((bn, item))) => {
                if tx.send(item).await.is_err() {
                    info!("Channel closed, stopping");
                    return Ok(());
                }
                debug!(block_number = bn, "Block sent to pipeline");
            }
            Some(Err((Some(bn), false, e))) => {
                warn!(block_number = bn, error = %e, "Block fetch failed, re-enqueueing")
            }
            Some(Err((Some(bn), true, e))) => {
                error!(block_number = bn, error = %e, "Fetch task panicked, re-enqueueing")
            }
            Some(Err((None, _, e))) => {
                error!(error = %e, "Fetch task panicked with unknown task id")
            }
            None => {}
        }
        let recovered = state.advance_and_recover();
        if recovered > 0 {
            warn!(recovered, "Recovered gap blocks — bookkeeping bug");
        }
    }
}

#[cfg(test)]
mod tests {
    use alloy_primitives::BlockHash;
    use eyre::bail;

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
    #[tokio::test]
    async fn fetcher_state_failure_panic_and_gap_recovery() {
        let mut s = FetcherState::<StubFetcher>::new(100);
        let id = s.tasks.spawn(async { (100u64, Ok(())) }).id();
        s.in_flight.insert(100, id);
        s.on_failure(100);
        assert!(
            s.failed.contains(&100) &&
                !s.in_flight.contains_key(&100) &&
                s.pop_failed() == Some(100)
        );
        let id2 = s.tasks.spawn(async { (101u64, Ok(())) }).id();
        assert!(s.on_panic(id2).is_none());
        s.in_flight.insert(101, id2);
        assert!(s.on_panic(id2) == Some(101) && s.failed.contains(&101));
        s.failed.clear();
        s.next_block = 104;
        s.sent.extend([100, 102]);
        assert_eq!(s.advance_and_recover(), 2);
        assert!(s.failed.contains(&101) && s.failed.contains(&103) && s.advance_and_recover() == 0);
    }
}
