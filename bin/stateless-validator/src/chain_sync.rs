//! Validator-specific pipeline components.
//!
//! Provides [`ValidatorProcessor`] (block validation via [`validate_block`]) and
//! [`ValidatorHooks`] (metrics integration) for the shared pipeline in
//! [`stateless_core::pipeline::run_pipeline`].

use std::{
    sync::{
        Arc,
        atomic::{AtomicU64, Ordering},
    },
    time::{Duration, Instant},
};

use alloy_consensus::Header;
use alloy_primitives::{B256, BlockHash, BlockNumber};
use alloy_rpc_types_eth::{Block, BlockId};
use eyre::{Result, ensure};
use op_alloy_rpc_types::Transaction;
use revm::state::Bytecode;
use salt::SaltWitness;
use stateless_common::{CodeFetchError, RpcClient};
use stateless_core::{
    data_types::collect_code_hashes,
    db::BlockMeta,
    executor::{BlockValidator, ValidationInput},
    pipeline::{BlockFetcher, BlockProcessor, ErrorAction, PipelineHooks, ProcessedBlock},
    withdrawals::MptWitness,
};
use stateless_db::ContractCache;
use tokio::task;
use tracing::{debug, error};

use crate::{metrics, r2_witness::R2WitnessClient};

/// Upper bound on one parent-header fetch. Unlike the block/witness fetches, the parent is
/// looked up by a hash that a reorg can permanently remove from the remote, so an unbounded
/// retry could pin this fetch slot forever; erroring out instead lets the pipeline re-enqueue
/// the block and re-resolve it by number.
const PARENT_HEADER_FETCH_TIMEOUT: Duration = Duration::from_secs(30);

/// Fetcher for the validator: fetches blocks + witnesses, wraps in [`ValidationTask`], and records
/// remote chain height for metrics.
///
/// Blocks, headers, and contract code always come from the data RPC. The witness comes from
/// `mega_getBlockWitness`, or from R2 first with that RPC path behind it when the `--r2-*`
/// flags configure a target ([`R2WitnessClient`]).
pub struct ValidatorFetcher {
    rpc_client: Arc<RpcClient>,
    /// `Some` ⇒ fetch witnesses from R2 first; `None` ⇒ RPC only.
    r2_witness: Option<Arc<R2WitnessClient>>,
    /// Whether the backend needs the parent header on every task.
    fetch_parent_header: bool,
    /// The chain head [`Self::latest_block_number`] last observed, which the R2 client reads
    /// to tell a frontier miss from a bucket hole. `0` until the first poll bands every miss
    /// as frontier.
    remote_head: AtomicU64,
}

impl ValidatorFetcher {
    /// A fetcher over `rpc_client`, trying `r2_witness` first when given and falling back to
    /// the client's RPC witness chain, or going straight to that chain otherwise.
    pub fn new(
        rpc_client: Arc<RpcClient>,
        r2_witness: Option<Arc<R2WitnessClient>>,
        fetch_parent_header: bool,
    ) -> Self {
        Self { rpc_client, r2_witness, fetch_parent_header, remote_head: AtomicU64::new(0) }
    }

    /// The witness for `(block_number, block_hash)`: from R2 when a target is configured,
    /// otherwise straight from the RPC witness chain.
    ///
    /// An R2 fetch is fallible and any failure hands the block to the RPC chain, which retries
    /// until it succeeds. The R2 client already recorded and logged what went wrong, so the
    /// pipeline sees the same infallible witness fetch it always did.
    async fn fetch_witness(
        &self,
        block_number: u64,
        block_hash: B256,
    ) -> (SaltWitness, MptWitness) {
        let remote_head = self.remote_head.load(Ordering::Relaxed);
        if let Some(r2) = &self.r2_witness &&
            let Ok(witness) = r2.get_witness(block_number, block_hash, remote_head).await
        {
            return witness;
        }
        self.rpc_client.get_witness(block_number, block_hash).await
    }
}

impl BlockFetcher for ValidatorFetcher {
    type Output = ValidationTask;

    async fn fetch(&self, block_number: u64) -> Result<ValidationTask> {
        let block_hash = self.rpc_client.get_block_hash(block_number).await;
        // Fetch by hash (not number) so a reorg between the hash lookup and the block fetch
        // surfaces as a hash mismatch rather than silently swapping the block under us.
        let block_fut = self.rpc_client.get_block(BlockId::Hash(block_hash.into()), true);
        let ((salt_witness, mpt_witness), block) =
            tokio::join!(self.fetch_witness(block_number, block_hash), block_fut);
        let parent_header = if self.fetch_parent_header {
            // verify_hash: a corrupt provider response is retried inside the client instead
            // of surfacing later as a fatal per-block validation failure.
            let header = self
                .rpc_client
                .get_header_with_deadline(
                    BlockId::Hash(block.header.parent_hash.into()),
                    true,
                    Some(Instant::now() + PARENT_HEADER_FETCH_TIMEOUT),
                )
                .await?;
            Some(header.inner)
        } else {
            None
        };
        Ok(ValidationTask { block, parent_header, salt_witness, mpt_witness })
    }

    async fn latest_block_number(&self) -> Result<u64> {
        let n = self.rpc_client.get_latest_block_number().await;
        self.remote_head.store(n, Ordering::Relaxed);
        metrics::set_remote_chain_height(n);
        Ok(n)
    }

    async fn block_hash(&self, block_number: u64) -> Result<BlockHash> {
        Ok(self.rpc_client.get_block_hash(block_number).await)
    }

    async fn latest_block_meta(&self) -> Result<BlockMeta> {
        let header = self.rpc_client.get_header(BlockId::latest(), false).await;
        Ok(BlockMeta::from_header(&header))
    }
}

/// Block with all data needed for validation, flowing through the fetch→worker channel.
#[derive(Clone, Debug)]
pub struct ValidationTask {
    pub block: Block<Transaction>,
    /// Parent consensus header, fetched only when the backend declares it needs one.
    pub parent_header: Option<Header>,
    pub salt_witness: SaltWitness,
    pub mpt_witness: MptWitness,
}

/// Result of successfully validating a block, flowing through the worker→advancer channel.
#[derive(Debug, Clone)]
pub struct ValidatedBlock {
    pub block_number: BlockNumber,
    pub block_hash: BlockHash,
    pub parent_hash: BlockHash,
    pub post_state_root: B256,
    pub post_withdrawals_root: B256,
    pub pre_state_root: B256,
    pub pre_withdrawals_root: B256,
}

impl ProcessedBlock for ValidatedBlock {
    fn block_number(&self) -> BlockNumber {
        self.block_number
    }

    fn block_hash(&self) -> BlockHash {
        self.block_hash
    }

    fn parent_hash(&self) -> BlockHash {
        self.parent_hash
    }

    fn to_block_meta(&self) -> BlockMeta {
        BlockMeta {
            block_number: self.block_number,
            block_hash: self.block_hash,
            post_state_root: self.post_state_root,
            post_withdrawals_root: self.post_withdrawals_root,
        }
    }

    fn verify_continuity(&self, previous_tip: &BlockMeta) -> eyre::Result<()> {
        ensure!(
            self.pre_state_root == previous_tip.post_state_root,
            "State root mismatch at block {}: expected {:?}, got {:?}",
            self.block_number,
            previous_tip.post_state_root,
            self.pre_state_root,
        );
        ensure!(
            self.pre_withdrawals_root == previous_tip.post_withdrawals_root,
            "Withdrawals root mismatch at block {}: expected {:?}, got {:?}",
            self.block_number,
            previous_tip.post_withdrawals_root,
            self.pre_withdrawals_root,
        );
        Ok(())
    }
}

/// Validation failure sent from worker to advancer.
#[derive(Debug, thiserror::Error)]
#[error("Block {block_number} ({block_hash}) validation failed: {error}")]
pub struct ValidationFailure {
    pub block_number: BlockNumber,
    pub block_hash: BlockHash,
    pub error: String,
    /// `true` for transient errors (RPC timeout) that are worth retrying.
    /// `false` for deterministic failures (validation mismatch) that should halt.
    pub transient: bool,
}

/// Block processor for the validator: resolves contract code, then validates each block
/// through the [`BlockValidator`] backend `V` (production wiring uses
/// [`stateless_core::MegaEvmValidator`]; alternative executor binaries supply their own).
pub struct ValidatorProcessor<V> {
    pub validator: Arc<V>,
    pub contract_cache: Arc<ContractCache>,
    pub rpc_client: Arc<RpcClient>,
}

impl<V> BlockProcessor for ValidatorProcessor<V>
where
    V: BlockValidator<Block<Transaction>> + Send + Sync + 'static,
{
    type Input = ValidationTask;
    type Output = ValidatedBlock;
    type Error = ValidationFailure;

    async fn process(
        &self,
        task: ValidationTask,
    ) -> std::result::Result<ValidatedBlock, ValidationFailure> {
        let block_number = task.block.header.number;
        let block_hash = task.block.header.hash;
        let tx_count = task.block.transactions.len() as u64;
        let gas_used = task.block.header.gas_used;
        let start = std::time::Instant::now();

        let fail = |error: String, transient: bool| ValidationFailure {
            block_number,
            block_hash,
            error,
            transient,
        };

        // Resolve contract codes via the shared three-tier chain. Memory/disk hits
        // are trusted; the RPC tier verifies each bytecode's hash inside `get_codes`.
        let codehashes: Vec<B256> = collect_code_hashes(&task.salt_witness.kvs);
        let (mut contracts, missing_contracts) = self
            .contract_cache
            .get(&codehashes)
            .map_err(|e| fail(format!("Failed to get contracts: {e}"), true))?;

        metrics::on_contract_cache_read(contracts.len() as u64, missing_contracts.len() as u64);

        if !missing_contracts.is_empty() {
            // The unbounded `get_codes` retries transport errors forever, so the only way this
            // errors is `VerificationFailure` — a deterministic bad upstream / bad witness.
            // The `Deadline` variant can't surface here because no deadline is passed.
            let fetched =
                self.rpc_client.get_codes(&missing_contracts, true).await.map_err(|e| match e {
                    CodeFetchError::VerificationFailure { .. } => {
                        fail(format!("Contract verification failed: {e}"), false)
                    }
                    CodeFetchError::Deadline(_) => {
                        unreachable!("unbounded get_codes cannot produce a deadline error: {e}")
                    }
                })?;

            let new_bytecodes: Vec<(B256, Bytecode)> = fetched.into_iter().collect();

            self.contract_cache
                .insert(&new_bytecodes)
                .map_err(|e| fail(format!("Failed to cache contracts: {e}"), true))?;
            contracts.extend(new_bytecodes);
        }

        // Extract fields before moving data into spawn_blocking
        let parent_hash = task.block.header.parent_hash;
        let pre_state_root = B256::from(
            task.salt_witness
                .state_root()
                .map_err(|e| fail(format!("Failed to compute state root: {e}"), false))?,
        );
        let post_state_root = task.block.header.state_root;
        let pre_withdrawals_root = task.mpt_witness.storage_root;
        let post_withdrawals_root = task
            .block
            .header
            .withdrawals_root
            .ok_or_else(|| fail("Withdrawals root not found in block".to_string(), false))?;

        // Validate in a blocking thread
        let validator = Arc::clone(&self.validator);
        let validation_result = task::spawn_blocking(move || {
            let ValidationTask { block, parent_header, salt_witness, mpt_witness } = task;
            let input = ValidationInput::new(&block, salt_witness, mpt_witness, &contracts);
            match &parent_header {
                Some(parent_header) => {
                    validator.validate_block(input.with_parent_header(parent_header))
                }
                None => validator.validate_block(input),
            }
        })
        .await
        .map_err(|e| fail(format!("Validation task panicked: {e}"), false))?;

        match &validation_result {
            Ok(stats) => {
                debug!(block_number, "Successfully validated block");
                metrics::on_validation_success(
                    start.elapsed().as_secs_f64(),
                    stats.witness_verification_time,
                    stats.block_replay_time,
                    stats.salt_update_time,
                    tx_count,
                    gas_used,
                    stats.state_reads,
                    stats.state_writes,
                );
                Ok(ValidatedBlock {
                    block_number,
                    block_hash,
                    parent_hash,
                    post_state_root,
                    post_withdrawals_root,
                    pre_state_root,
                    pre_withdrawals_root,
                })
            }
            Err(e) => {
                error!(block_number, error = %e, "Failed to validate block");
                Err(fail(e.to_string(), false))
            }
        }
    }

    fn error_action(&self, error: &ValidationFailure) -> ErrorAction {
        if error.transient { ErrorAction::Retry } else { ErrorAction::Halt }
    }

    fn on_task_done(&self, worker_id: usize, success: bool) {
        metrics::on_worker_task_done(worker_id, success);
    }
}

/// Pipeline hooks for the validator: metrics updates on advance/reorg.
pub struct ValidatorHooks;

impl PipelineHooks for ValidatorHooks {
    type Output = ValidatedBlock;

    fn post_advance(&self, new_tip: &BlockMeta) -> eyre::Result<()> {
        metrics::set_chain_height(new_tip.block_number);
        Ok(())
    }

    fn on_reorg(
        &self,
        _rollback_to: alloy_primitives::BlockNumber,
        depth: u64,
        _reverted_hashes: &[alloy_primitives::BlockHash],
    ) -> eyre::Result<()> {
        metrics::on_reorg(depth);
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use stateless_core::pipeline::ProcessedBlock;

    use super::*;
    use crate::test_support::make_block_meta;

    #[test]
    fn test_verify_continuity_success() {
        let tip = make_block_meta(10);
        let validated = ValidatedBlock {
            block_number: 11,
            block_hash: BlockHash::from([11u8; 32]),
            parent_hash: tip.block_hash,
            post_state_root: B256::from([3u8; 32]),
            post_withdrawals_root: B256::from([4u8; 32]),
            pre_state_root: tip.post_state_root,
            pre_withdrawals_root: tip.post_withdrawals_root,
        };
        validated.verify_continuity(&tip).unwrap();
    }

    #[test]
    fn test_verify_continuity_state_root_mismatch() {
        let tip = make_block_meta(10);
        let validated = ValidatedBlock {
            block_number: 11,
            block_hash: BlockHash::from([11u8; 32]),
            parent_hash: tip.block_hash,
            post_state_root: B256::from([3u8; 32]),
            post_withdrawals_root: B256::from([4u8; 32]),
            pre_state_root: B256::from([99u8; 32]),
            pre_withdrawals_root: tip.post_withdrawals_root,
        };
        let err = validated.verify_continuity(&tip).unwrap_err();
        assert!(err.to_string().contains("State root mismatch"));
    }

    #[test]
    fn test_verify_continuity_withdrawals_root_mismatch() {
        let tip = make_block_meta(10);
        let validated = ValidatedBlock {
            block_number: 11,
            block_hash: BlockHash::from([11u8; 32]),
            parent_hash: tip.block_hash,
            post_state_root: B256::from([3u8; 32]),
            post_withdrawals_root: B256::from([4u8; 32]),
            pre_state_root: tip.post_state_root,
            pre_withdrawals_root: B256::from([99u8; 32]),
        };
        let err = validated.verify_continuity(&tip).unwrap_err();
        assert!(err.to_string().contains("Withdrawals root mismatch"));
    }
}
