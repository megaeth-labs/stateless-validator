//! Generic three-stage chain sync pipeline: fetch → process → advance.
mod advancer;
mod divergence;
mod fetcher;
use std::{future::Future, sync::Arc, time::Duration};

use advancer::chain_advancer;
pub use advancer::{BisectResolver, ReorgResolution, ReorgResolver};
use alloy_primitives::{BlockHash, BlockNumber};
pub use divergence::{DivergenceError, DivergenceLookups, find_divergence_point};
use eyre::{Result, anyhow};
pub use fetcher::block_fetcher;
use tokio::task::JoinHandle;
use tokio_util::sync::CancellationToken;
use tracing::{debug, error, info, warn};

use crate::{ChainStore, db::BlockMeta};
#[derive(Debug, Clone)]
#[non_exhaustive]
pub struct PipelineConfig {
    pub concurrent_workers: usize,
    pub sync_target: Option<u64>,
    pub poll_interval: Duration,
    pub error_restart_delay: Duration,
    pub tip_buffer: u64,
    pub await_handles_timeout: Duration,
    pub stale_reset_threshold: Option<u64>,
    pub in_flight_multiplier: usize,
    pub fetch_window_multiplier: u64,
}
impl PipelineConfig {
    pub fn validate(&self) -> Result<(), String> {
        if let Some(t) = self.stale_reset_threshold &&
            self.tip_buffer >= t
        {
            return Err(format!(
                "tip_buffer ({}) must be smaller than stale_reset_threshold ({t})",
                self.tip_buffer
            ));
        }
        Ok(())
    }
    pub fn fetcher_max_in_flight(&self) -> usize {
        self.concurrent_workers * self.in_flight_multiplier
    }
    pub fn channel_capacity(&self) -> usize {
        self.fetcher_max_in_flight()
    }
    pub fn fetch_window(&self) -> u64 {
        (self.fetcher_max_in_flight() as u64) * self.fetch_window_multiplier
    }
}
impl Default for PipelineConfig {
    fn default() -> Self {
        Self {
            concurrent_workers: num_cpus::get_physical(),
            sync_target: None,
            poll_interval: Duration::from_millis(100),
            error_restart_delay: Duration::from_secs(1),
            tip_buffer: 0,
            await_handles_timeout: Duration::from_secs(30),
            stale_reset_threshold: None,
            in_flight_multiplier: 2,
            fetch_window_multiplier: 4,
        }
    }
}
#[derive(Debug)]
pub enum PipelineOutcome {
    Shutdown,
    Reorg(ReorgEvent),
    Fatal(String),
    Retry(String),
}
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ErrorAction {
    Retry,
    Halt,
}
pub(crate) type WorkerResult<T> =
    std::result::Result<T, (Arc<dyn std::error::Error + Send + Sync>, ErrorAction)>;
#[derive(Debug)]
pub struct ReorgEvent {
    pub rollback_to: BlockNumber,
    pub depth: u64,
    pub reverted_hashes: Vec<BlockHash>,
}
pub trait BlockFetcher: Send + Sync + 'static {
    type Output: Send + 'static;
    fn fetch(&self, block_number: u64) -> impl Future<Output = Result<Self::Output>> + Send;
    fn latest_block_number(&self) -> impl Future<Output = Result<u64>> + Send;
    fn block_hash(&self, block_number: u64) -> impl Future<Output = Result<BlockHash>> + Send;
    fn latest_block_meta(&self) -> impl Future<Output = Result<BlockMeta>> + Send;
}
impl<F: BlockFetcher> BlockFetcher for Arc<F> {
    type Output = F::Output;
    fn fetch(&self, n: u64) -> impl Future<Output = Result<Self::Output>> + Send {
        (**self).fetch(n)
    }
    fn latest_block_number(&self) -> impl Future<Output = Result<u64>> + Send {
        (**self).latest_block_number()
    }
    fn block_hash(&self, n: u64) -> impl Future<Output = Result<BlockHash>> + Send {
        (**self).block_hash(n)
    }
    fn latest_block_meta(&self) -> impl Future<Output = Result<BlockMeta>> + Send {
        (**self).latest_block_meta()
    }
}
pub trait ProcessedBlock: Send + 'static {
    fn block_number(&self) -> BlockNumber;
    fn block_hash(&self) -> BlockHash;
    fn parent_hash(&self) -> BlockHash;
    fn to_block_meta(&self) -> BlockMeta;
    fn verify_continuity(&self, _: &BlockMeta) -> Result<()> {
        Ok(())
    }
}
pub trait BlockProcessor: Send + Sync + 'static {
    type Input: Send + 'static;
    type Output: ProcessedBlock;
    type Error: std::error::Error + Send + Sync + 'static;
    fn process(
        &self,
        input: Self::Input,
    ) -> impl Future<Output = std::result::Result<Self::Output, Self::Error>> + Send;
    fn error_action(&self, _: &Self::Error) -> ErrorAction {
        ErrorAction::Halt
    }
    fn on_task_done(&self, _: usize, _: bool) {}
}
pub trait PipelineHooks: Send + Sync + 'static {
    type Output: ProcessedBlock;
    fn pre_advance(&self, _: &[Self::Output]) -> Result<()> {
        Ok(())
    }
    fn post_advance(&self, _: &BlockMeta) -> Result<()> {
        Ok(())
    }
    fn on_reorg(&self, _: BlockNumber, _: u64, _: &[BlockHash]) -> Result<()> {
        Ok(())
    }
    fn on_stale_reset(&self, _: &BlockMeta) -> Result<()> {
        Ok(())
    }
}
fn spawn_workers<P: BlockProcessor>(
    processor: Arc<P>,
    fetch_rx: kanal::Receiver<P::Input>,
    result_tx: kanal::Sender<WorkerResult<P::Output>>,
    count: usize,
) -> Vec<JoinHandle<()>> {
    (0..count)
        .map(|worker_id| {
            let (p, rx, tx) = (processor.clone(), fetch_rx.clone(), result_tx.clone());
            tokio::spawn(async move {
                let (rx, tx) = (rx.to_async(), tx.to_async());
                while let Ok(input) = rx.recv().await {
                    let res = match p.process(input).await {
                        Ok(out) => {
                            p.on_task_done(worker_id, true);
                            Ok(out)
                        }
                        Err(e) => {
                            p.on_task_done(worker_id, false);
                            let act = p.error_action(&e);
                            Err((Arc::new(e) as Arc<dyn std::error::Error + Send + Sync>, act))
                        }
                    };
                    if tx.send(res).await.is_err() {
                        debug!(worker_id, "Result channel closed, stopping");
                        return;
                    }
                }
                debug!(worker_id, "Fetch channel closed, stopping");
            })
        })
        .collect()
}
pub async fn run_pipeline<F, S, P, H, R>(
    fetcher: Arc<F>,
    store: Arc<S>,
    processor: Arc<P>,
    hooks: Arc<H>,
    config: Arc<PipelineConfig>,
    shutdown: CancellationToken,
    resolver: R,
) -> Result<()>
where
    F: BlockFetcher<Output = P::Input>,
    S: ChainStore + 'static,
    P: BlockProcessor,
    H: PipelineHooks<Output = P::Output>,
    R: ReorgResolver<F, S>,
{
    config.validate().map_err(|e| anyhow!("invalid pipeline config: {e}"))?;
    loop {
        if shutdown.is_cancelled() {
            return Ok(());
        }
        let tip = match store.get_canonical_tip()? {
            Some(t) => t,
            None => store.get_anchor()?.ok_or_else(|| anyhow!("No anchor or tip in database"))?,
        };
        let start = tip.block_number + 1;
        info!(start_block = start, "Starting cycle");
        let cap = config.channel_capacity();
        let ((ftx, frx), (rtx, rrx), f_stop) = (
            kanal::bounded(cap),
            kanal::bounded::<WorkerResult<P::Output>>(cap),
            CancellationToken::new(),
        );
        let fh = tokio::spawn(block_fetcher(
            fetcher.clone(),
            ftx,
            start,
            config.clone(),
            f_stop.clone(),
        ));
        let wh = spawn_workers(processor.clone(), frx, rtx, config.concurrent_workers);
        let outcome = chain_advancer(
            &*fetcher,
            store.clone(),
            hooks.clone(),
            &resolver,
            rrx,
            tip,
            shutdown.clone(),
        )
        .await;
        f_stop.cancel();
        await_handles(fh, wh, config.await_handles_timeout).await;
        match outcome {
            Ok(PipelineOutcome::Shutdown) => {
                info!("Shutting down");
                return Ok(());
            }
            Ok(PipelineOutcome::Fatal(m)) => {
                error!(error = %m, "Fatal error, halting");
                return Err(anyhow!("Pipeline halted: {m}"));
            }
            Ok(PipelineOutcome::Reorg(ev)) => {
                warn!(rollback_to = ev.rollback_to, depth = ev.depth, "Reorg detected, restarting");
                hooks.on_reorg(ev.rollback_to, ev.depth, &ev.reverted_hashes)?;
                store.rollback_chain(ev.rollback_to)?;
                continue;
            }
            Ok(PipelineOutcome::Retry(m)) => warn!(reason = %m, "Cycle ended with retry"),
            Err(e) => error!(error = %e, "Cycle ended with unexpected error"),
        }
        if handle_transient_restart(&*fetcher, &*store, &*hooks, &config, &shutdown).await? {
            return Ok(());
        }
    }
}
async fn handle_transient_restart<F: BlockFetcher, S: ChainStore, H: PipelineHooks>(
    fetcher: &F,
    store: &S,
    hooks: &H,
    config: &PipelineConfig,
    shutdown: &CancellationToken,
) -> Result<bool> {
    if let Some(th) = config.stale_reset_threshold {
        let latest = tokio::select! { r = fetcher.latest_block_number() => r, _ = shutdown.cancelled() => return Ok(true) };
        if let (Ok(latest), Ok(Some(tip))) = (latest, store.get_canonical_tip()) &&
            latest > tip.block_number + th
        {
            warn!(
                tip = tip.block_number,
                chain_latest = latest,
                threshold = th,
                "Stale local data, resetting"
            );
            let meta = tokio::select! { r = fetcher.latest_block_meta() => r, _ = shutdown.cancelled() => return Ok(true) };
            match meta {
                Ok(a) => {
                    hooks.on_stale_reset(&a)?;
                    store.reset_to_anchor(&a)?;
                    return Ok(false);
                }
                Err(e) => warn!(error = %e, "Failed to fetch latest block for anchor reset"),
            }
        }
    }
    tokio::select! { _ = tokio::time::sleep(config.error_restart_delay) => Ok(false), _ = shutdown.cancelled() => Ok(true) }
}
async fn await_handles(
    fetcher: JoinHandle<Result<()>>,
    workers: Vec<JoinHandle<()>>,
    timeout: Duration,
) {
    tokio::select! {
        _ = async {
            if let Err(e) = fetcher.await { warn!(error = %e, "Fetcher task panicked"); }
            for h in workers { if let Err(e) = h.await { warn!(error = %e, "Worker task panicked"); } }
        } => {}
        _ = tokio::time::sleep(timeout) => warn!(?timeout, "Timed out waiting for background tasks"),
    }
}

#[cfg(test)]
mod tests;
