//! Validator-specific pipeline components.
//!
//! Provides [`ValidatorProcessor`] (block validation via a [`BlockValidator`] backend) and
//! [`ValidatorHooks`] (metrics integration) for the shared pipeline in
//! [`stateless_core::pipeline::run_pipeline`].

use std::{
    collections::{HashMap, VecDeque},
    sync::{
        Arc, Mutex,
        atomic::{AtomicU64, Ordering},
    },
    time::{Duration, Instant},
};

use alloy_consensus::Header;
use alloy_primitives::{B256, BlockHash, BlockNumber};
use alloy_rpc_types_eth::{Block, BlockId, BlockNumberOrTag};
use eyre::{Result, ensure};
use op_alloy_rpc_types::Transaction;
use revm::state::Bytecode;
use salt::SaltWitness;
use stateless_common::{CodeFetchError, RpcClient};
use stateless_core::{
    db::BlockMeta,
    executor::{BlockInput, BlockValidator, VerifiedValidationInput, VerifiedWitness},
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

/// Maximum number of hash-verified `(block_hash -> state_root)` entries retained in
/// [`ValidatorFetcher`]'s parent-root cache. Covers normal in-flight prefetch windows and recent
/// reorg history (~64 KiB) so steady-state chain sync incurs zero extra parent-header RPCs when
/// the backend does not require parent headers to be fetched directly.
const PARENT_STATE_ROOT_CACHE_CAPACITY: usize = 1024;

/// Bounded wait for a cache-miss `eth_getHeaderByHash` parent-header lookup.
///
/// Generous enough to ride out brief RPC lag, while ensuring a stale reorged-away block whose
/// parent was pruned on upstream times out cleanly and retries on the canonical fork instead of
/// wedging a fetch slot or worker.
const PARENT_HEADER_TIMEOUT: Duration = Duration::from_secs(60);

/// Bounded wait for `eth_getCodeByHash` contract bytecode fetches inside [`ValidatorProcessor`].
///
/// Witness proof verification and anchoring the verified witness state root against the
/// hash-verified parent header's `state_root` always run before any code hash is extracted or
/// fetched. This timeout adds defense-in-depth (including against reorg-pruned bytecode on a stale
/// fork) while mapping expiry to a transient retry so legitimate RPC sync lag never halts the
/// validator.
const CODE_FETCH_TIMEOUT: Duration = Duration::from_secs(60);

/// Bounded FIFO cache of hash-verified `(block_hash -> state_root)` pairs.
struct RecentStateRoots {
    entries: HashMap<BlockHash, B256>,
    order: VecDeque<BlockHash>,
}

impl RecentStateRoots {
    fn new() -> Self {
        Self::with_capacity(PARENT_STATE_ROOT_CACHE_CAPACITY)
    }

    fn empty() -> Self {
        Self::with_capacity(0)
    }

    fn with_capacity(capacity: usize) -> Self {
        Self { entries: HashMap::with_capacity(capacity), order: VecDeque::with_capacity(capacity) }
    }

    fn get(&self, hash: &BlockHash) -> Option<B256> {
        self.entries.get(hash).copied()
    }

    fn insert(&mut self, hash: BlockHash, state_root: B256) {
        if self.entries.insert(hash, state_root).is_some() {
            return;
        }
        if self.order.len() >= PARENT_STATE_ROOT_CACHE_CAPACITY &&
            let Some(oldest) = self.order.pop_front()
        {
            self.entries.remove(&oldest);
        }
        self.order.push_back(hash);
    }
}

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
    /// Recently fetched hash-verified `(block_hash -> state_root)` pairs so consecutive fetches
    /// resolve `expected_parent_state_root` without an extra RPC round trip. Only populated and
    /// consulted when `fetch_parent_header` is false; backends that attach the parent header
    /// resolve the expected root directly from it.
    recent_state_roots: Mutex<RecentStateRoots>,
}

impl ValidatorFetcher {
    /// A fetcher over `rpc_client`, trying `r2_witness` first when given and falling back to
    /// the client's RPC witness chain, or going straight to that chain otherwise.
    pub fn new(
        rpc_client: Arc<RpcClient>,
        r2_witness: Option<Arc<R2WitnessClient>>,
        fetch_parent_header: bool,
    ) -> Self {
        let recent_state_roots = Mutex::new(if fetch_parent_header {
            RecentStateRoots::empty()
        } else {
            RecentStateRoots::new()
        });
        Self {
            rpc_client,
            r2_witness,
            fetch_parent_header,
            remote_head: AtomicU64::new(0),
            recent_state_roots,
        }
    }

    fn record_state_root(&self, hash: BlockHash, state_root: B256) {
        self.recent_state_roots.lock().unwrap_or_else(|e| e.into_inner()).insert(hash, state_root);
    }

    fn lookup_state_root(&self, hash: BlockHash) -> Option<B256> {
        self.recent_state_roots.lock().unwrap_or_else(|e| e.into_inner()).get(&hash)
    }

    /// Resolves the hash-verified `state_root` of `parent_hash`, consulting the local cache first
    /// and falling back to a bounded, hash-verified `eth_getHeaderByHash` RPC on miss.
    async fn resolve_parent_state_root(&self, parent_hash: BlockHash) -> Result<B256> {
        if let Some(root) = self.lookup_state_root(parent_hash) {
            return Ok(root);
        }
        let deadline = Instant::now() + PARENT_HEADER_TIMEOUT;
        let parent_header = self
            .rpc_client
            .get_header_with_deadline(BlockId::Hash(parent_hash.into()), true, Some(deadline))
            .await
            .map_err(|e| eyre::eyre!("Failed to fetch parent header {parent_hash:?}: {e}"))?;
        self.record_state_root(parent_header.hash, parent_header.state_root);
        Ok(parent_header.state_root)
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
        // Fetch the hash-verified header (same RPC as `get_block_hash`). When the backend does
        // not require the parent header, cache its `(hash -> state_root)` immediately so
        // concurrent `block_number + 1` fetches hit the parent-root cache without an extra RPC
        // round trip.
        let header = self
            .rpc_client
            .get_header(BlockId::Number(BlockNumberOrTag::Number(block_number)), true)
            .await;
        let block_hash = header.hash;
        if !self.fetch_parent_header {
            self.record_state_root(block_hash, header.state_root);
        }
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
        let expected_parent_state_root = if block_number > 0 {
            match &parent_header {
                Some(parent) => Some(parent.state_root),
                None => Some(self.resolve_parent_state_root(block.header.parent_hash).await?),
            }
        } else {
            None
        };
        Ok(ValidationTask {
            block,
            parent_header,
            salt_witness,
            mpt_witness,
            expected_parent_state_root,
        })
    }

    async fn latest_block_number(&self) -> Result<u64> {
        let n = self.rpc_client.get_latest_block_number().await;
        self.remote_head.store(n, Ordering::Relaxed);
        metrics::ChainMetrics::set_remote_height(n);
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
    /// Hash-verified `state_root` of `block.header.parent_hash`, populated by
    /// [`ValidatorFetcher`].
    ///
    /// [`ValidatorProcessor`] verifies the SALT witness and checks its state root against this
    /// root (resolving the parent header on demand if omitted for a non-genesis block) strictly
    /// before extracting code hashes or issuing `eth_getCodeByHash` RPCs.
    pub expected_parent_state_root: Option<B256>,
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

/// Block processor for the validator: verifies each block's SALT witness, anchors its state root
/// to the hash-verified parent header, resolves contract code, then validates through the
/// [`BlockValidator`] backend `V` (production wiring uses [`stateless_core::MegaEvmValidator`];
/// the Kona binary uses its own backend through the same verified-witness route).
pub struct ValidatorProcessor<V> {
    pub validator: Arc<V>,
    pub contract_cache: Arc<ContractCache>,
    pub rpc_client: Arc<RpcClient>,
}

impl<V> ValidatorProcessor<V>
where
    V: BlockValidator<Block<Transaction>> + Send + Sync + 'static,
{
    async fn process_with_timeouts(
        &self,
        task: ValidationTask,
        parent_header_timeout: Duration,
        code_fetch_timeout: Duration,
    ) -> std::result::Result<ValidatedBlock, ValidationFailure> {
        let ValidationTask {
            block,
            parent_header,
            salt_witness,
            mpt_witness,
            expected_parent_state_root,
        } = task;
        let block_number = block.header.number;
        let block_hash = block.header.hash;
        let tx_count = block.transactions.len() as u64;
        let gas_used = block.header.gas_used;
        let start = Instant::now();

        let fail = |error: String, transient: bool| ValidationFailure {
            block_number,
            block_hash,
            error,
            transient,
        };

        // Fail fast on header/block completeness before paying witness verification cost.
        if !block.is_complete() {
            return Err(fail(
                "Expecting full transaction data, only found hashes".to_string(),
                false,
            ));
        }
        let parent_hash = block.header.parent_hash;
        let post_state_root = block.header.state_root;
        let pre_withdrawals_root = mpt_witness.storage_root;
        let post_withdrawals_root = block
            .header
            .withdrawals_root
            .ok_or_else(|| fail("Withdrawals root not found in block".to_string(), false))?;

        // Verify the SALT witness strictly before extracting code hashes, touching the contract
        // cache, or issuing `eth_getCodeByHash` RPCs. This runs for every backend: single-pass
        // backends (e.g. Kona) also verify the proof internally during execution, and that
        // duplicate verification is accepted until upstream exposes a post-verify hook.
        let verified = task::spawn_blocking(move || VerifiedWitness::verify(salt_witness))
            .await
            .map_err(|e| fail(format!("Witness verification task panicked: {e}"), false))?
            .map_err(|e| {
                error!(block_number, error = %e, "Failed to validate block");
                fail(e.to_string(), false)
            })?;
        let pre_state_root = verified.state_root();

        // Anchor the verified witness state root against the hash-verified parent header before
        // extracting code hashes or calling `eth_getCodeByHash`. Prevents a compromised witness
        // source from forging a self-consistent fake root with nonexistent codehashes to stall
        // workers and amplify code RPCs before continuity checking runs.
        let expected_parent_state_root = match expected_parent_state_root {
            Some(root) => Some(root),
            None if block_number > 0 => {
                let deadline = Instant::now() + parent_header_timeout;
                let parent_header = self
                    .rpc_client
                    .get_header_with_deadline(
                        BlockId::Hash(parent_hash.into()),
                        true,
                        Some(deadline),
                    )
                    .await
                    .map_err(|e| {
                        fail(format!("Failed to fetch parent header {parent_hash:?}: {e}"), true)
                    })?;
                Some(parent_header.state_root)
            }
            None => None,
        };
        if let Some(expected) = expected_parent_state_root &&
            pre_state_root != expected
        {
            let msg = format!(
                "State root mismatch at block {block_number}: expected {expected:?}, got {pre_state_root:?}"
            );
            error!(block_number, error = %msg, "Failed to validate block");
            return Err(fail(msg, false));
        }

        // Resolve contract codes via the shared three-tier chain. Memory/disk hits
        // are trusted; the RPC tier verifies each bytecode's hash inside
        // `get_codes_with_deadline`. Code hashes come from the verified witness only.
        let codehashes: Vec<B256> = verified.code_hashes();
        let (mut contracts, missing_contracts) = self
            .contract_cache
            .get(&codehashes)
            .map_err(|e| fail(format!("Failed to get contracts: {e}"), true))?;

        metrics::ChainMetrics::on_contract_cache_read(
            contracts.len() as u64,
            missing_contracts.len() as u64,
        );

        if !missing_contracts.is_empty() {
            // Bounded deadline as defense-in-depth (e.g. reorg-pruned bytecode or prolonged RPC
            // outage): expiry maps to `transient = true` so legitimate RPC sync lag retries
            // cleanly via pipeline restart without halting or wedging a worker.
            let deadline = Instant::now() + code_fetch_timeout;
            let fetched = self
                .rpc_client
                .get_codes_with_deadline(&missing_contracts, true, Some(deadline))
                .await
                .map_err(|e| match e {
                    CodeFetchError::VerificationFailure { .. } => {
                        fail(format!("Contract verification failed: {e}"), false)
                    }
                    CodeFetchError::Deadline(e) => {
                        fail(format!("Contract bytecode fetch timed out: {e}"), true)
                    }
                })?;

            let new_bytecodes: Vec<(B256, Bytecode)> = fetched.into_iter().collect();

            self.contract_cache
                .insert(&new_bytecodes)
                .map_err(|e| fail(format!("Failed to cache contracts: {e}"), true))?;
            contracts.extend(new_bytecodes);
        }

        // Replay and validate in a blocking thread using the verified-witness input shape for
        // every backend. The trait's default `validate_block_with_verified_witness` converts back
        // to a raw witness for backends that only implement `validate_block` (e.g. Kona).
        let validator = Arc::clone(&self.validator);
        let validation_result = task::spawn_blocking(move || {
            let input = VerifiedValidationInput::new(&block, verified, mpt_witness, &contracts);
            match &parent_header {
                Some(parent_header) => validator
                    .validate_block_with_verified_witness(input.with_parent_header(parent_header)),
                None => validator.validate_block_with_verified_witness(input),
            }
        })
        .await
        .map_err(|e| fail(format!("Validation task panicked: {e}"), false))?;

        match &validation_result {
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
        self.process_with_timeouts(task, PARENT_HEADER_TIMEOUT, CODE_FETCH_TIMEOUT).await
    }

    fn error_action(&self, error: &ValidationFailure) -> ErrorAction {
        if error.transient { ErrorAction::Retry } else { ErrorAction::Halt }
    }

    fn on_task_done(&self, worker_id: usize, success: bool) {
        metrics::ChainMetrics::on_worker_task_done(worker_id, success);
    }
}

/// Pipeline hooks for the validator: metrics updates on advance/reorg.
pub struct ValidatorHooks;

impl PipelineHooks for ValidatorHooks {
    type Output = ValidatedBlock;

    fn post_advance(&self, new_tip: &BlockMeta) -> eyre::Result<()> {
        metrics::ChainMetrics::set_local_height(new_tip.block_number);
        Ok(())
    }

    fn on_reorg(
        &self,
        _rollback_to: alloy_primitives::BlockNumber,
        depth: u64,
        _reverted_hashes: &[alloy_primitives::BlockHash],
    ) -> eyre::Result<()> {
        metrics::ChainMetrics::on_reorg(depth);
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    #[cfg(not(feature = "test-bucket-resize"))]
    use std::sync::atomic::AtomicUsize;

    #[cfg(not(feature = "test-bucket-resize"))]
    use jsonrpsee::server::ServerConfigBuilder;
    #[cfg(not(feature = "test-bucket-resize"))]
    use jsonrpsee_types::error::ErrorObject;
    #[cfg(not(feature = "test-bucket-resize"))]
    use salt::{METADATA_KEYS_RANGE, SaltValue};
    #[cfg(not(feature = "test-bucket-resize"))]
    use stateless_common::{BackoffPolicy, RpcClientConfig};
    #[cfg(not(feature = "test-bucket-resize"))]
    use stateless_core::{
        ContractStore, MegaEvmValidator, ValidationStats, chain_spec::ChainSpec,
        data_types::collect_code_hashes, executor::ValidationInput, pipeline::ProcessedBlock,
    };
    #[cfg(not(feature = "test-bucket-resize"))]
    use stateless_test_utils::{fixtures::TestFixtures, mock_rpc::serve_with_config};

    use super::*;
    #[cfg(not(feature = "test-bucket-resize"))]
    use crate::ValidatorDB;
    use crate::test_support::make_block_meta;

    #[cfg(not(feature = "test-bucket-resize"))]
    async fn mock_code_server() -> (jsonrpsee::server::ServerHandle, String, Arc<AtomicUsize>) {
        let code_requests = Arc::new(AtomicUsize::new(0));
        let (handle, url) = serve_with_config(
            ServerConfigBuilder::default().build(),
            Arc::clone(&code_requests),
            |module| {
                module
                    .register_method("eth_getCodeByHash", |_, counter, _| {
                        counter.fetch_add(1, Ordering::SeqCst);
                        Ok::<alloy_primitives::Bytes, ErrorObject<'static>>(Default::default())
                    })
                    .unwrap();
            },
        )
        .await;
        (handle, url, code_requests)
    }

    #[cfg(not(feature = "test-bucket-resize"))]
    fn processor_with_validator<V>(
        validator: V,
        url: &str,
    ) -> (tempfile::TempDir, ValidatorProcessor<V>) {
        let tmp = tempfile::tempdir().unwrap();
        let db = Arc::new(ValidatorDB::new(tmp.path().join("validator.redb")).unwrap());
        let processor = ValidatorProcessor {
            validator: Arc::new(validator),
            contract_cache: Arc::new(ContractCache::new(db as Arc<dyn ContractStore>)),
            rpc_client: Arc::new(RpcClient::new(&[url], &[url]).unwrap()),
        };
        (tmp, processor)
    }

    #[cfg(not(feature = "test-bucket-resize"))]
    fn processor_with_contracts<V>(
        validator: V,
        url: &str,
        fx: &TestFixtures,
    ) -> (tempfile::TempDir, ValidatorProcessor<V>)
    where
        V: BlockValidator<Block<Transaction>> + Send + Sync + 'static,
    {
        let (tmp, processor) = processor_with_validator(validator, url);
        let contracts: Vec<(B256, Bytecode)> =
            fx.contracts.iter().map(|(hash, code)| (*hash, code.clone())).collect();
        processor.contract_cache.insert(&contracts).unwrap();
        (tmp, processor)
    }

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

    /// `RecentStateRoots` updates existing keys in place and evicts the oldest inserted key once
    /// the bounded capacity is exceeded.
    #[test]
    fn recent_state_roots_is_bounded_fifo_and_updates_existing() {
        let hash = |i: u64| {
            let mut bytes = [0u8; 32];
            bytes[..8].copy_from_slice(&i.to_le_bytes());
            BlockHash::from(bytes)
        };
        let mut cache = RecentStateRoots::new();
        let updated = B256::from([1u8; 32]);
        cache.insert(hash(0), B256::from([0u8; 32]));
        cache.insert(hash(0), updated);
        let root = B256::from([7u8; 32]);
        for i in 1..PARENT_STATE_ROOT_CACHE_CAPACITY as u64 {
            cache.insert(hash(i), root);
        }
        assert_eq!(cache.get(&hash(0)), Some(updated));
        cache.insert(hash(PARENT_STATE_ROOT_CACHE_CAPACITY as u64), root);
        assert_eq!(cache.get(&hash(0)), None, "oldest entry must be evicted");
        assert_eq!(cache.get(&hash(1)), Some(root));
        assert_eq!(cache.get(&hash(PARENT_STATE_ROOT_CACHE_CAPACITY as u64)), Some(root));
    }

    /// `ValidatorProcessor::process` must verify the `SaltWitness` before extracting code hashes
    /// or issuing any `eth_getCodeByHash` RPC calls.
    #[cfg(not(feature = "test-bucket-resize"))]
    #[tokio::test]
    async fn processor_verifies_witness_before_fetching_codes() {
        let fx = TestFixtures::mainnet_shared();
        let (_, hash) = *fx.paired_blocks().first().expect("paired mainnet fixtures");
        let mut tampered = fx.salt_witnesses[&hash].clone();
        let entry = tampered
            .kvs
            .iter_mut()
            .filter(|(k, _)| !METADATA_KEYS_RANGE.contains(k))
            .find_map(|(_, v)| v.as_mut().filter(|sv| !sv.value().is_empty()))
            .unwrap();
        let mut value = entry.value().to_vec();
        value[0] ^= 0x01;
        *entry = SaltValue::new(entry.key(), &value);
        assert!(!collect_code_hashes(&tampered.kvs).is_empty());

        let (handle, url, code_requests) = mock_code_server().await;
        let validator = MegaEvmValidator::new(ChainSpec::from_genesis(fx.load_genesis().unwrap()));
        let (_tmp, processor) = processor_with_validator(validator, &url);

        let task = ValidationTask {
            block: fx.blocks[&hash].clone(),
            parent_header: None,
            salt_witness: tampered,
            mpt_witness: fx.mpt_witness(&hash),
            expected_parent_state_root: None,
        };
        let err = processor.process(task).await.unwrap_err();
        assert!(!err.transient, "bad witness must be a deterministic failure: {err:?}");
        assert_eq!(code_requests.load(Ordering::SeqCst), 0);
        handle.stop().unwrap();
    }

    /// A witness whose state root does not match the hash-verified parent header must be rejected
    /// before any `eth_getCodeByHash` RPC is issued (processor-verified Mega-EVM path).
    #[cfg(not(feature = "test-bucket-resize"))]
    #[tokio::test]
    async fn processor_rejects_mismatched_parent_state_root_before_fetching_codes() {
        let fx = TestFixtures::synthetic_shared();
        let (_, hash) = *fx.paired_blocks().first().expect("paired synthetic fixtures");
        let (handle, url, code_requests) = mock_code_server().await;
        let validator = MegaEvmValidator::new(ChainSpec::from_genesis(fx.load_genesis().unwrap()));
        let (_tmp, processor) = processor_with_validator(validator, &url);

        let task = ValidationTask {
            block: fx.blocks[&hash].clone(),
            parent_header: None,
            salt_witness: fx.salt_witnesses[&hash].clone(),
            mpt_witness: fx.mpt_witness(&hash),
            expected_parent_state_root: Some(B256::repeat_byte(0xAA)),
        };
        let err = tokio::time::timeout(Duration::from_secs(5), processor.process(task))
            .await
            .expect("must not hang on mismatched parent root")
            .unwrap_err();
        assert!(!err.transient, "root mismatch must halt deterministically: {err:?}");
        assert!(err.error.contains("State root mismatch"), "unexpected error: {err}");
        assert_eq!(code_requests.load(Ordering::SeqCst), 0);
        handle.stop().unwrap();
    }

    /// A backend that only implements raw `validate_block` (the Kona-style route) must not be
    /// reached when the verified witness state root mismatches the parent root; no code RPC is
    /// issued either.
    #[cfg(not(feature = "test-bucket-resize"))]
    #[tokio::test]
    async fn processor_anchors_before_forwarding_to_backend() {
        #[derive(Debug, thiserror::Error)]
        #[error("backend must not be called after root mismatch")]
        struct NoCallError;

        struct AnchorProbe;
        impl BlockValidator<Block<Transaction>> for AnchorProbe {
            type Error = NoCallError;

            fn validate_block(
                &self,
                _input: ValidationInput<'_, Block<Transaction>>,
            ) -> Result<ValidationStats, NoCallError> {
                Err(NoCallError)
            }
        }

        let fx = TestFixtures::synthetic_shared();
        let (_, hash) = *fx.paired_blocks().first().expect("paired synthetic fixtures");
        let (handle, url, code_requests) = mock_code_server().await;
        let (_tmp, processor) = processor_with_validator(AnchorProbe, &url);

        let task = ValidationTask {
            block: fx.blocks[&hash].clone(),
            parent_header: None,
            salt_witness: fx.salt_witnesses[&hash].clone(),
            mpt_witness: fx.mpt_witness(&hash),
            expected_parent_state_root: Some(B256::repeat_byte(0xAA)),
        };
        let err = tokio::time::timeout(Duration::from_secs(5), processor.process(task))
            .await
            .expect("must not hang on mismatched parent root")
            .unwrap_err();
        assert!(!err.transient, "root mismatch must halt deterministically: {err:?}");
        assert!(err.error.contains("State root mismatch"), "unexpected error: {err}");
        assert_eq!(code_requests.load(Ordering::SeqCst), 0);
        handle.stop().unwrap();
    }

    /// The processor verifies the witness and passes `VerifiedValidationInput` to backends that
    /// override `validate_block_with_verified_witness`, preserving the parent header without
    /// touching the raw `validate_block` route or issuing code RPCs when contracts are cached.
    #[cfg(not(feature = "test-bucket-resize"))]
    #[tokio::test]
    async fn processor_routes_verified_witness_to_consuming_backend() {
        use std::sync::Mutex as StdMutex;

        #[derive(Debug, thiserror::Error)]
        #[error("raw validate_block route must not be used")]
        struct RawRouteError;

        struct VerifiedProbe {
            calls: Arc<StdMutex<Option<(B256, B256)>>>,
        }
        impl BlockValidator<Block<Transaction>> for VerifiedProbe {
            type Error = RawRouteError;

            fn validate_block(
                &self,
                _input: ValidationInput<'_, Block<Transaction>>,
            ) -> Result<ValidationStats, RawRouteError> {
                Err(RawRouteError)
            }

            fn validate_block_with_verified_witness(
                &self,
                input: VerifiedValidationInput<'_, Block<Transaction>>,
            ) -> Result<ValidationStats, RawRouteError> {
                let parent = input.parent_header.expect("parent header must reach backend");
                *self.calls.lock().unwrap() =
                    Some((input.verified_witness.state_root(), parent.hash_slow()));
                Ok(ValidationStats::default())
            }
        }

        let fx = TestFixtures::synthetic_shared();
        let (_, hash) = *fx.paired_blocks().first().expect("paired synthetic fixtures");
        let block = &fx.blocks[&hash];
        let parent =
            &fx.blocks.get(&block.header.parent_hash).expect("parent block fixture").header.inner;
        let witness_root = B256::from(fx.salt_witnesses[&hash].state_root().unwrap());
        let (handle, url, code_requests) = mock_code_server().await;
        let calls = Arc::new(StdMutex::new(None));
        let probe = VerifiedProbe { calls: Arc::clone(&calls) };
        let (_tmp, processor) = processor_with_contracts(probe, &url, fx);

        let task = ValidationTask {
            block: block.clone(),
            parent_header: Some(parent.clone()),
            salt_witness: fx.salt_witnesses[&hash].clone(),
            mpt_witness: fx.mpt_witness(&hash),
            expected_parent_state_root: Some(parent.state_root),
        };
        let validated = tokio::time::timeout(Duration::from_secs(5), processor.process(task))
            .await
            .expect("processor must not hang")
            .expect("mock backend must accept the verified input");
        assert_eq!(validated.pre_state_root, witness_root);
        assert_eq!(*calls.lock().unwrap(), Some((witness_root, block.header.parent_hash)));
        assert_eq!(code_requests.load(Ordering::SeqCst), 0);
        handle.stop().unwrap();
    }

    /// Backends that only implement `validate_block` (e.g. Kona) receive the verified witness
    /// through the default `validate_block_with_verified_witness` forwarding: the parent header is
    /// preserved and the raw witness is re-verified internally by the backend.
    #[cfg(not(feature = "test-bucket-resize"))]
    #[tokio::test]
    async fn processor_default_forwarding_preserves_parent_header_for_raw_backend() {
        use std::sync::Mutex as StdMutex;

        #[derive(Debug, thiserror::Error)]
        #[error("unexpected probe error")]
        struct ProbeError;

        struct RawRouteProbe {
            calls: Arc<StdMutex<Option<(B256, B256)>>>,
        }
        impl BlockValidator<Block<Transaction>> for RawRouteProbe {
            type Error = ProbeError;

            fn validate_block(
                &self,
                input: ValidationInput<'_, Block<Transaction>>,
            ) -> Result<ValidationStats, ProbeError> {
                let parent = input.parent_header.expect("parent header must reach backend");
                let root = B256::from(input.salt_witness.state_root().unwrap());
                *self.calls.lock().unwrap() = Some((root, parent.hash_slow()));
                Ok(ValidationStats::default())
            }
        }

        let fx = TestFixtures::synthetic_shared();
        let (_, hash) = *fx.paired_blocks().first().expect("paired synthetic fixtures");
        let block = &fx.blocks[&hash];
        let parent =
            &fx.blocks.get(&block.header.parent_hash).expect("parent block fixture").header.inner;
        let witness_root = B256::from(fx.salt_witnesses[&hash].state_root().unwrap());
        let (handle, url, code_requests) = mock_code_server().await;
        let calls = Arc::new(StdMutex::new(None));
        let probe = RawRouteProbe { calls: Arc::clone(&calls) };
        let (_tmp, processor) = processor_with_contracts(probe, &url, fx);

        let task = ValidationTask {
            block: block.clone(),
            parent_header: Some(parent.clone()),
            salt_witness: fx.salt_witnesses[&hash].clone(),
            mpt_witness: fx.mpt_witness(&hash),
            expected_parent_state_root: Some(parent.state_root),
        };
        let validated = tokio::time::timeout(Duration::from_secs(5), processor.process(task))
            .await
            .expect("processor must not hang")
            .expect("mock backend must accept forwarded input");
        assert_eq!(validated.pre_state_root, witness_root);
        assert_eq!(*calls.lock().unwrap(), Some((witness_root, block.header.parent_hash)));
        assert_eq!(code_requests.load(Ordering::SeqCst), 0);
        handle.stop().unwrap();
    }

    /// Defense-in-depth: even when the witness state root matches the parent root, an unresponsive
    /// `eth_getCodeByHash` returning `"0x"` must time out cleanly as a transient `Retry`.
    #[cfg(not(feature = "test-bucket-resize"))]
    #[tokio::test]
    async fn processor_bounds_code_fetch_and_classifies_timeout_as_transient() {
        let fx = TestFixtures::mainnet_shared();
        let (_, hash) = *fx.paired_blocks().first().expect("paired mainnet fixtures");
        let witness = fx.salt_witnesses[&hash].clone();
        let witness_root = B256::from(witness.state_root().unwrap());
        assert!(!collect_code_hashes(&witness.kvs).is_empty());

        let (handle, url, code_requests) = mock_code_server().await;
        let rpc_config = RpcClientConfig {
            rpc_retry: BackoffPolicy::new(Duration::from_millis(10), Duration::from_millis(20)),
            per_attempt_timeout: Duration::from_secs(1),
            ..RpcClientConfig::validator()
        };
        let rpc_client = Arc::new(
            RpcClient::new_with_config(&[url.as_str()], &[url.as_str()], rpc_config, None).unwrap(),
        );
        let tmp = tempfile::tempdir().unwrap();
        let db = Arc::new(ValidatorDB::new(tmp.path().join("validator.redb")).unwrap());
        let processor = ValidatorProcessor {
            validator: Arc::new(MegaEvmValidator::new(ChainSpec::from_genesis(
                fx.load_genesis().unwrap(),
            ))),
            contract_cache: Arc::new(ContractCache::new(db as Arc<dyn ContractStore>)),
            rpc_client,
        };

        let task = ValidationTask {
            block: fx.blocks[&hash].clone(),
            parent_header: None,
            salt_witness: witness,
            mpt_witness: fx.mpt_witness(&hash),
            expected_parent_state_root: Some(witness_root),
        };
        let err = tokio::time::timeout(
            Duration::from_secs(5),
            processor.process_with_timeouts(
                task,
                Duration::from_secs(5),
                Duration::from_millis(150),
            ),
        )
        .await
        .expect("bounded code fetch must not hang indefinitely")
        .unwrap_err();

        assert!(
            err.transient,
            "code-fetch timeout must be transient for sync-lag retries: {err:?}"
        );
        assert_eq!(processor.error_action(&err), ErrorAction::Retry);
        assert!(err.error.contains("Contract bytecode fetch timed out"), "got: {err}");
        assert!(code_requests.load(Ordering::SeqCst) >= 1);
        handle.stop().unwrap();
    }
}
