//! Exponential + binary search for local/remote canonical chain divergence.
use alloy_primitives::{BlockHash, BlockNumber};
use tracing::{debug, instrument};

use crate::{
    db::{StoreError, StoreResult},
    pipeline::BlockFetcher,
};
pub trait DivergenceLookups {
    fn get_hash(&self, block_number: BlockNumber) -> StoreResult<Option<BlockHash>>;
    fn get_earliest(&self) -> StoreResult<Option<(BlockNumber, BlockHash)>>;
}
#[derive(Debug, thiserror::Error)]
pub enum DivergenceError {
    #[error(
        "Catastrophic reorg: earliest local block {block_number} hash mismatch (local: {local_hash:?}, remote: {remote_hash:?}). Manual restart required."
    )]
    CatastrophicReorg { block_number: BlockNumber, local_hash: BlockHash, remote_hash: BlockHash },
    #[error(
        "Local chain corrupt: block {block_number} missing during reorg resolution. Manual restart required."
    )]
    LocalChainCorrupt { block_number: BlockNumber },
    #[error(transparent)]
    Transient(#[from] eyre::Error),
}
impl From<StoreError> for DivergenceError {
    fn from(e: StoreError) -> Self {
        Self::Transient(e.into())
    }
}
impl DivergenceError {
    pub fn is_fatal(&self) -> bool {
        matches!(self, Self::CatastrophicReorg { .. } | Self::LocalChainCorrupt { .. })
    }
}
#[instrument(skip_all, fields(mismatch_block), name = "find_divergence")]
pub async fn find_divergence_point<F: BlockFetcher, L: DivergenceLookups + ?Sized>(
    fetcher: &F,
    lookups: &L,
    mismatch_block: u64,
) -> std::result::Result<u64, DivergenceError> {
    let earliest = lookups
        .get_earliest()?
        .ok_or(DivergenceError::LocalChainCorrupt { block_number: mismatch_block })?;
    let remote = fetcher.block_hash(earliest.0).await?;
    if remote != earliest.1 {
        return Err(DivergenceError::CatastrophicReorg {
            block_number: earliest.0,
            local_hash: earliest.1,
            remote_hash: remote,
        });
    }
    let (mut step, mut hi, mut lo) = (1u64, mismatch_block, earliest.0);
    while hi > earliest.0 {
        let n = hi.saturating_sub(step).max(earliest.0);
        let local =
            lookups.get_hash(n)?.ok_or(DivergenceError::LocalChainCorrupt { block_number: n })?;
        if fetcher.block_hash(n).await? == local {
            lo = n;
            break;
        }
        hi = n;
        step *= 2;
    }
    let (mut left, mut right, mut best) = (lo, hi, lo);
    while left <= right {
        let mid = left + (right - left) / 2;
        let local = lookups
            .get_hash(mid)?
            .ok_or(DivergenceError::LocalChainCorrupt { block_number: mid })?;
        if fetcher.block_hash(mid).await? == local {
            best = mid;
            left = mid + 1;
        } else {
            right = mid.saturating_sub(1);
        }
    }
    debug!(divergence_point = best, mismatch_block, "Found divergence point");
    Ok(best)
}
