//! Advancer stage: reorders processed blocks, detects reorgs, and batches chain commits.
use std::{collections::BTreeMap, sync::Arc};

use eyre::Result;
use tokio_util::sync::CancellationToken;
use tracing::{debug, error, warn};

use crate::{
    ChainStore,
    db::BlockMeta,
    pipeline::{
        BlockFetcher, DivergenceError, DivergenceLookups, ErrorAction, PipelineHooks,
        PipelineOutcome, ProcessedBlock, ReorgEvent, WorkerResult, find_divergence_point,
    },
};
/// Outcome of a [`ReorgResolver::resolve`] call.
#[derive(Debug, Clone)]
pub enum ReorgResolution {
    Floor(u64),
    Fatal(String),
    Retry(String),
}
/// Pluggable strategy that resolves the rollback floor when a reorg is detected.
pub trait ReorgResolver<F, S>: Send + Sync {
    fn resolve(
        &self,
        fetcher: &F,
        store: &S,
        persisted_tip: u64,
    ) -> impl core::future::Future<Output = Result<ReorgResolution>> + Send;
}
/// Bisection resolver for history-owning stores implementing [`DivergenceLookups`].
pub struct BisectResolver;
impl<F, S> ReorgResolver<F, S> for BisectResolver
where
    F: BlockFetcher,
    S: DivergenceLookups + Send + Sync,
{
    async fn resolve(&self, fetcher: &F, store: &S, persisted_tip: u64) -> Result<ReorgResolution> {
        Ok(find_divergence_point(fetcher, store, persisted_tip)
            .await
            .map_or_else(ReorgResolution::from, ReorgResolution::Floor))
    }
}
impl From<DivergenceError> for ReorgResolution {
    fn from(e: DivergenceError) -> Self {
        if e.is_fatal() { Self::Fatal(e.to_string()) } else { Self::Retry(e.to_string()) }
    }
}
fn map_worker_err(
    err: Arc<dyn std::error::Error + Send + Sync>,
    action: ErrorAction,
) -> PipelineOutcome {
    match action {
        ErrorAction::Halt => {
            error!(error = %err, "Fatal processing error, halting");
            PipelineOutcome::Fatal(err.to_string())
        }
        ErrorAction::Retry => {
            warn!(error = %err, "Transient processing error, restarting cycle");
            PipelineOutcome::Retry(err.to_string())
        }
    }
}
/// Receives processed blocks, drains ready bursts for batched disk commits, checks continuity,
/// and resolves reorgs.
pub(crate) async fn chain_advancer<F, S, H, R>(
    fetcher: &F,
    store: Arc<S>,
    hooks: Arc<H>,
    resolver: &R,
    result_rx: kanal::Receiver<WorkerResult<H::Output>>,
    initial_tip: BlockMeta,
    shutdown: CancellationToken,
) -> Result<PipelineOutcome>
where
    F: BlockFetcher,
    S: ChainStore + 'static,
    H: PipelineHooks,
    R: ReorgResolver<F, S>,
{
    let (rx, mut next_expected, mut persisted_tip, mut tip) =
        (result_rx.to_async(), initial_tip.block_number + 1, initial_tip.block_number, initial_tip);
    let (mut buf, mut batch, mut pending_err) =
        (BTreeMap::<u64, H::Output>::new(), Vec::new(), None);
    loop {
        if let Some((e, a)) = pending_err.take() {
            return Ok(map_worker_err(e, a));
        }
        let item = tokio::select! {
            r = rx.recv() => match r {
                Ok(Ok(it)) => it,
                Ok(Err((e, a))) => return Ok(map_worker_err(e, a)),
                Err(_) => return Ok(PipelineOutcome::Shutdown),
            },
            _ = shutdown.cancelled() => return Ok(PipelineOutcome::Shutdown),
        };
        buf.insert(item.block_number(), item);
        while let Ok(Some(next)) = rx.try_recv() {
            match next {
                Ok(it) => {
                    buf.insert(it.block_number(), it);
                }
                Err(e) => {
                    pending_err = Some(e);
                    break;
                }
            }
        }
        batch.clear();
        while let Some(it) = buf.remove(&next_expected) {
            if it.parent_hash() != tip.block_hash {
                debug!(block = next_expected, expected_parent = ?tip.block_hash, actual_parent = ?it.parent_hash(), "Parent hash mismatch — reorg detected");
                let rollback_to = match resolver.resolve(fetcher, &store, persisted_tip).await? {
                    ReorgResolution::Floor(f) => f,
                    ReorgResolution::Fatal(m) => return Ok(PipelineOutcome::Fatal(m)),
                    ReorgResolution::Retry(m) => return Ok(PipelineOutcome::Retry(m)),
                };
                let mut reverted_hashes = Vec::new();
                for n in ((rollback_to + 1)..=persisted_tip).rev() {
                    match store.get_block_hash(n) {
                        Ok(Some(h)) => reverted_hashes.push(h),
                        Ok(None) => break,
                        Err(e) => warn!(block_number = n, error = %e, "Failed to read block hash"),
                    }
                }
                reverted_hashes.reverse();
                return Ok(PipelineOutcome::Reorg(ReorgEvent {
                    rollback_to,
                    depth: persisted_tip.saturating_sub(rollback_to),
                    reverted_hashes,
                }));
            }
            if let Err(e) = it.verify_continuity(&tip) {
                error!(block = next_expected, error = %e, "State continuity check failed, halting");
                return Ok(PipelineOutcome::Fatal(e.to_string()));
            }
            tip = it.to_block_meta();
            next_expected += 1;
            batch.push(it);
        }
        if !batch.is_empty() {
            let (st, hk, mut owned) = (store.clone(), hooks.clone(), std::mem::take(&mut batch));
            let advanced = owned.len();
            batch = match tokio::task::spawn_blocking(move || {
                let metas: Vec<BlockMeta> =
                    owned.iter().map(ProcessedBlock::to_block_meta).collect();
                hk.pre_advance(&owned)?;
                st.advance_chain(&metas)?;
                owned.clear();
                Ok::<_, eyre::Report>(owned)
            })
            .await
            {
                Ok(b) => b?,
                Err(je) => match je.try_into_panic() {
                    Ok(p) => std::panic::resume_unwind(p),
                    Err(e) => return Err(e.into()),
                },
            };
            persisted_tip = tip.block_number;
            debug!(tip = persisted_tip, advanced, buffered = buf.len(), "Chain advanced");
            hooks.post_advance(&tip)?;
        }
    }
}
