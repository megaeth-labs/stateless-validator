//! Validator-specific pipeline components: fetcher, processor, and metrics hooks.
use std::sync::{
    Arc,
    atomic::{AtomicU64, Ordering},
};

use alloy_primitives::{B256, BlockHash, BlockNumber};
use alloy_rpc_types_eth::{Block, BlockId};
use eyre::{Result, ensure};
use op_alloy_rpc_types::Transaction;
use revm::state::Bytecode;
use salt::SaltWitness;
use stateless_common::{CodeFetchError, RpcClient};
use stateless_core::{
    chain_spec::ChainSpec,
    data_types::collect_code_hashes,
    db::BlockMeta,
    executor::validate_block,
    pipeline::{BlockFetcher, BlockProcessor, ErrorAction, PipelineHooks, ProcessedBlock},
    withdrawals::MptWitness,
};
use stateless_db::ContractCache;
use tokio::task;
use tracing::{debug, error};

use crate::{metrics, r2_witness::R2WitnessClient};
pub struct ValidatorFetcher {
    rpc_client: Arc<RpcClient>,
    r2_witness: Option<Arc<R2WitnessClient>>,
    remote_head: AtomicU64,
}
impl ValidatorFetcher {
    pub fn new(rpc_client: Arc<RpcClient>, r2_witness: Option<Arc<R2WitnessClient>>) -> Self {
        Self { rpc_client, r2_witness, remote_head: AtomicU64::new(0) }
    }
    async fn fetch_witness(&self, n: u64, h: B256) -> (SaltWitness, MptWitness) {
        let head = self.remote_head.load(Ordering::Relaxed);
        if let Some(r2) = &self.r2_witness &&
            let Ok(w) = r2.get_witness(n, h, head).await
        {
            return w;
        }
        self.rpc_client.get_witness(n, h).await
    }
}
impl BlockFetcher for ValidatorFetcher {
    type Output = ValidationTask;
    async fn fetch(&self, n: u64) -> Result<ValidationTask> {
        let h = self.rpc_client.get_block_hash(n).await;
        let ((salt_witness, mpt_witness), block) = tokio::join!(
            self.fetch_witness(n, h),
            self.rpc_client.get_block(BlockId::Hash(h.into()), true),
        );
        Ok(ValidationTask { block, salt_witness, mpt_witness })
    }
    async fn latest_block_number(&self) -> Result<u64> {
        let n = self.rpc_client.get_latest_block_number().await;
        self.remote_head.store(n, Ordering::Relaxed);
        metrics::ChainMetrics::set_remote_height(n);
        Ok(n)
    }
    async fn block_hash(&self, n: u64) -> Result<BlockHash> {
        Ok(self.rpc_client.get_block_hash(n).await)
    }
    async fn latest_block_meta(&self) -> Result<BlockMeta> {
        Ok(BlockMeta::from_header(&self.rpc_client.get_header(BlockId::latest(), false).await))
    }
}
#[derive(Clone, Debug)]
pub struct ValidationTask {
    pub block: Block<Transaction>,
    pub salt_witness: SaltWitness,
    pub mpt_witness: MptWitness,
}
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
    fn verify_continuity(&self, prev: &BlockMeta) -> eyre::Result<()> {
        ensure!(
            self.pre_state_root == prev.post_state_root,
            "State root mismatch at block {}: expected {:?}, got {:?}",
            self.block_number,
            prev.post_state_root,
            self.pre_state_root
        );
        ensure!(
            self.pre_withdrawals_root == prev.post_withdrawals_root,
            "Withdrawals root mismatch at block {}: expected {:?}, got {:?}",
            self.block_number,
            prev.post_withdrawals_root,
            self.pre_withdrawals_root
        );
        Ok(())
    }
}
#[derive(Debug, thiserror::Error)]
#[error("Block {block_number} ({block_hash}) validation failed: {error}")]
pub struct ValidationFailure {
    pub block_number: BlockNumber,
    pub block_hash: BlockHash,
    pub error: String,
    pub transient: bool,
}
pub struct ValidatorProcessor {
    pub chain_spec: Arc<ChainSpec>,
    pub contract_cache: Arc<ContractCache>,
    pub rpc_client: Arc<RpcClient>,
}
impl BlockProcessor for ValidatorProcessor {
    type Input = ValidationTask;
    type Output = ValidatedBlock;
    type Error = ValidationFailure;
    async fn process(
        &self,
        task: ValidationTask,
    ) -> std::result::Result<ValidatedBlock, ValidationFailure> {
        let (block_number, block_hash, tx_count, gas_used, start) = (
            task.block.header.number,
            task.block.header.hash,
            task.block.transactions.len() as u64,
            task.block.header.gas_used,
            std::time::Instant::now(),
        );
        let fail = |error: String, transient: bool| ValidationFailure {
            block_number,
            block_hash,
            error,
            transient,
        };
        let hashes = collect_code_hashes(&task.salt_witness.kvs);
        let (mut contracts, missing) = self
            .contract_cache
            .get(&hashes)
            .map_err(|e| fail(format!("Failed to get contracts: {e}"), true))?;
        metrics::ChainMetrics::on_contract_cache_read(contracts.len() as u64, missing.len() as u64);
        if !missing.is_empty() {
            let fetched = self.rpc_client.get_codes(&missing, true).await.map_err(|e| match e {
                CodeFetchError::VerificationFailure { .. } => {
                    fail(format!("Contract verification failed: {e}"), false)
                }
                CodeFetchError::Deadline(_) => unreachable!("unbounded get_codes: {e}"),
            })?;
            let new_codes: Vec<(B256, Bytecode)> = fetched.into_iter().collect();
            self.contract_cache
                .insert(&new_codes)
                .map_err(|e| fail(format!("Failed to cache contracts: {e}"), true))?;
            contracts.extend(new_codes);
        }
        let (parent_hash, post_state_root, pre_withdrawals_root) = (
            task.block.header.parent_hash,
            task.block.header.state_root,
            task.mpt_witness.storage_root,
        );
        let pre_state_root = B256::from(
            task.salt_witness
                .state_root()
                .map_err(|e| fail(format!("Failed to compute state root: {e}"), false))?,
        );
        let post_withdrawals_root = task
            .block
            .header
            .withdrawals_root
            .ok_or_else(|| fail("Withdrawals root not found in block".into(), false))?;
        let spec = self.chain_spec.clone();
        let res = task::spawn_blocking(move || {
            validate_block(&spec, &task.block, task.salt_witness, task.mpt_witness, &contracts)
        })
        .await
        .map_err(|e| fail(format!("Validation task panicked: {e}"), false))?;
        match &res {
            Ok(stats) => {
                debug!(block_number, "Successfully validated block");
                metrics::ChainMetrics::on_validation_success(
                    start.elapsed().as_secs_f64(),
                    stats,
                    tx_count,
                    gas_used,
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
    fn error_action(&self, e: &ValidationFailure) -> ErrorAction {
        if e.transient { ErrorAction::Retry } else { ErrorAction::Halt }
    }
    fn on_task_done(&self, id: usize, ok: bool) {
        metrics::ChainMetrics::on_worker_task_done(id, ok);
    }
}
pub struct ValidatorHooks;
impl PipelineHooks for ValidatorHooks {
    type Output = ValidatedBlock;
    fn post_advance(&self, tip: &BlockMeta) -> eyre::Result<()> {
        metrics::ChainMetrics::set_local_height(tip.block_number);
        Ok(())
    }
    fn on_reorg(&self, _: BlockNumber, depth: u64, _: &[BlockHash]) -> eyre::Result<()> {
        metrics::ChainMetrics::on_reorg(depth);
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use stateless_core::pipeline::ProcessedBlock;

    use super::*;
    use crate::test_support::make_block_meta;
    #[test]
    fn verify_continuity_checks_both_roots() {
        let tip = make_block_meta(10);
        let base = ValidatedBlock {
            block_number: 11,
            block_hash: BlockHash::from([11u8; 32]),
            parent_hash: tip.block_hash,
            post_state_root: B256::from([3u8; 32]),
            post_withdrawals_root: B256::from([4u8; 32]),
            pre_state_root: tip.post_state_root,
            pre_withdrawals_root: tip.post_withdrawals_root,
        };
        base.verify_continuity(&tip).unwrap();
        assert!(
            ValidatedBlock { pre_state_root: B256::from([99u8; 32]), ..base.clone() }
                .verify_continuity(&tip)
                .unwrap_err()
                .to_string()
                .contains("State root mismatch")
        );
        assert!(
            ValidatedBlock { pre_withdrawals_root: B256::from([99u8; 32]), ..base }
                .verify_continuity(&tip)
                .unwrap_err()
                .to_string()
                .contains("Withdrawals root mismatch")
        );
    }
}
