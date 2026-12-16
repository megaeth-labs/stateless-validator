//! Validator-specific pipeline components.
//!
//! Provides [`ValidatorProcessor`] (block validation via [`validate_block_with_verified_witness`])
//! and [`ValidatorHooks`] (metrics integration) for the shared pipeline in
//! [`stateless_core::pipeline::run_pipeline`].

use std::{
    collections::{HashMap, VecDeque},
    sync::{
        Arc, Mutex,
        atomic::{AtomicU64, Ordering},
    },
    time::{Duration, Instant},
};

use alloy_primitives::{B256, BlockHash, BlockNumber};
use alloy_rpc_types_eth::{Block, BlockId, BlockNumberOrTag};
use eyre::{Result, ensure};
use op_alloy_rpc_types::Transaction;
use revm::state::Bytecode;
use salt::SaltWitness;
use stateless_common::{CodeFetchError, RpcClient};
use stateless_core::{
    chain_spec::ChainSpec,
    db::BlockMeta,
    executor::{BlockInput, VerifiedWitness, validate_block_with_verified_witness},
    pipeline::{BlockFetcher, BlockProcessor, ErrorAction, PipelineHooks, ProcessedBlock},
    withdrawals::MptWitness,
};
use stateless_db::ContractCache;
use tokio::task;
use tracing::{debug, error};

use crate::{metrics, r2_witness::R2WitnessClient};

/// Maximum number of hash-verified `(block_hash -> state_root)` entries retained in
/// [`ValidatorFetcher`]'s parent-root cache. Covers normal in-flight prefetch windows and recent
/// reorg history (~64 KiB) so steady-state chain sync incurs zero extra parent-header RPCs.
const PARENT_STATE_ROOT_CACHE_CAPACITY: usize = 1024;

/// Bounded wait for a cache-miss `eth_getHeaderByHash` parent-header lookup.
///
/// Generous enough to ride out brief RPC lag, while ensuring a stale reorged-away block whose
/// parent was pruned on upstream times out cleanly and retries on the canonical fork instead of
/// wedging a fetch slot or worker.
const PARENT_HEADER_TIMEOUT: Duration = Duration::from_secs(60);

/// Bounded wait for `eth_getCodeByHash` contract bytecode fetches inside [`ValidatorProcessor`].
///
/// Primary defense against forged codehashes is anchoring `verified.state_root()` against the
/// hash-verified parent header's `state_root` before calling `get_codes_with_deadline`. This
/// timeout adds defense-in-depth (including against reorg-pruned bytecode on a stale fork) while
/// mapping expiry to a transient retry so legitimate RPC sync lag never halts the validator.
const CODE_FETCH_TIMEOUT: Duration = Duration::from_secs(60);

/// Bounded FIFO cache of hash-verified `(block_hash -> state_root)` pairs.
struct RecentStateRoots {
    entries: HashMap<BlockHash, B256>,
    order: VecDeque<BlockHash>,
}

impl RecentStateRoots {
    fn new() -> Self {
        Self {
            entries: HashMap::with_capacity(PARENT_STATE_ROOT_CACHE_CAPACITY),
            order: VecDeque::with_capacity(PARENT_STATE_ROOT_CACHE_CAPACITY),
        }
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
    /// The chain head [`Self::latest_block_number`] last observed, which the R2 client reads
    /// to tell a frontier miss from a bucket hole. `0` until the first poll bands every miss
    /// as frontier.
    remote_head: AtomicU64,
    /// Recently fetched hash-verified `(block_hash -> state_root)` pairs so consecutive fetches
    /// resolve `expected_parent_state_root` without an extra RPC round trip.
    recent_state_roots: Mutex<RecentStateRoots>,
}

impl ValidatorFetcher {
    /// A fetcher over `rpc_client`, trying `r2_witness` first when given and falling back to
    /// the client's RPC witness chain, or going straight to that chain otherwise.
    pub fn new(rpc_client: Arc<RpcClient>, r2_witness: Option<Arc<R2WitnessClient>>) -> Self {
        Self {
            rpc_client,
            r2_witness,
            remote_head: AtomicU64::new(0),
            recent_state_roots: Mutex::new(RecentStateRoots::new()),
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
        // Fetch the hash-verified header (same RPC as `get_block_hash`) and cache its
        // `(hash -> state_root)` immediately so concurrent `block_number + 1` fetches hit the
        // parent-root cache without an extra RPC round trip.
        let header = self
            .rpc_client
            .get_header(BlockId::Number(BlockNumberOrTag::Number(block_number)), true)
            .await;
        let block_hash = header.hash;
        self.record_state_root(block_hash, header.state_root);
        // Fetch by hash (not number) so a reorg between the hash lookup and the block fetch
        // surfaces as a hash mismatch rather than silently swapping the block under us.
        let block_fut = self.rpc_client.get_block(BlockId::Hash(block_hash.into()), true);
        let ((salt_witness, mpt_witness), block) =
            tokio::join!(self.fetch_witness(block_number, block_hash), block_fut);
        let expected_parent_state_root = if block_number > 0 {
            Some(self.resolve_parent_state_root(block.header.parent_hash).await?)
        } else {
            None
        };
        Ok(ValidationTask { block, salt_witness, mpt_witness, expected_parent_state_root })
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
    pub salt_witness: SaltWitness,
    pub mpt_witness: MptWitness,
    /// Hash-verified `state_root` of `block.header.parent_hash`, populated by
    /// [`ValidatorFetcher`].
    ///
    /// [`ValidatorProcessor`] checks `verified.state_root()` against this root (resolving the
    /// parent header on demand if omitted for a non-genesis block) strictly before issuing
    /// `eth_getCodeByHash` RPCs.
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

/// Block processor for the validator: validates blocks using EVM execution.
pub struct ValidatorProcessor {
    pub chain_spec: Arc<ChainSpec>,
    pub contract_cache: Arc<ContractCache>,
    pub rpc_client: Arc<RpcClient>,
}

impl ValidatorProcessor {
    async fn process_with_timeouts(
        &self,
        task: ValidationTask,
        parent_header_timeout: Duration,
        code_fetch_timeout: Duration,
    ) -> std::result::Result<ValidatedBlock, ValidationFailure> {
        let ValidationTask { block, salt_witness, mpt_witness, expected_parent_state_root } = task;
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

        // Verify the witness strictly before extracting code hashes or fetching bytecodes.
        let verified = task::spawn_blocking(move || VerifiedWitness::verify(salt_witness))
            .await
            .map_err(|e| fail(format!("Witness verification task panicked: {e}"), false))?
            .map_err(|e| {
                error!(block_number, error = %e, "Failed to validate block");
                fail(e.to_string(), false)
            })?;

        let pre_state_root = verified.state_root();

        // Anchor `verified.state_root()` against the hash-verified parent header before extracting
        // code hashes or calling `eth_getCodeByHash`. Prevents a compromised witness source from
        // forging a self-consistent fake root with nonexistent codehashes to stall workers and
        // amplify code RPCs before `chain_advancer::verify_continuity` runs.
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
        // are trusted; the RPC tier verifies each bytecode's hash inside `get_codes_with_deadline`.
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

        // Replay and validate against the already-verified witness in a blocking thread
        let chain_spec = self.chain_spec.clone();
        let validation_result = task::spawn_blocking(move || {
            validate_block_with_verified_witness(
                &chain_spec,
                &block,
                verified,
                mpt_witness,
                &contracts,
            )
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

impl BlockProcessor for ValidatorProcessor {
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

    /// `ValidatorProcessor::process` must verify the `SaltWitness` before extracting code hashes
    /// or issuing any `eth_getCodeByHash` RPC calls.
    #[tokio::test]
    async fn processor_verifies_witness_before_fetching_codes() {
        use std::sync::atomic::AtomicUsize;

        use jsonrpsee::server::ServerConfigBuilder;
        use jsonrpsee_types::error::ErrorObject;
        use salt::{METADATA_KEYS_RANGE, SaltValue};
        use stateless_core::ContractStore;
        use stateless_test_utils::{fixtures::TestFixtures, mock_rpc::serve_with_config};

        let fx = TestFixtures::mainnet_shared();
        let (_, hash) = *fx.paired_blocks().first().expect("paired mainnet fixtures");
        let mut tampered = fx.salt_witnesses[&hash].clone();
        let entry = tampered
            .kvs
            .iter_mut()
            .filter(|(k, _)| !METADATA_KEYS_RANGE.contains(k))
            .find_map(|(_, v)| v.as_mut().filter(|sv| !sv.value().is_empty()))
            .unwrap();
        let mut v = entry.value().to_vec();
        v[0] ^= 0x01;
        *entry = SaltValue::new(entry.key(), &v);
        assert!(!stateless_core::collect_code_hashes(&tampered.kvs).is_empty());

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

        let tmp = tempfile::tempdir().unwrap();
        let db = Arc::new(crate::ValidatorDB::new(tmp.path().join("validator.redb")).unwrap());
        let processor = ValidatorProcessor {
            chain_spec: Arc::new(ChainSpec::from_genesis(fx.load_genesis().unwrap())),
            contract_cache: Arc::new(ContractCache::new(db as Arc<dyn ContractStore>)),
            rpc_client: Arc::new(RpcClient::new(&[url.as_str()], &[url.as_str()]).unwrap()),
        };

        let task = ValidationTask {
            block: fx.blocks[&hash].clone(),
            salt_witness: tampered,
            mpt_witness: fx.mpt_witness(&hash),
            expected_parent_state_root: None,
        };
        let err = processor.process(task).await.unwrap_err();
        assert!(!err.transient, "bad witness must be a deterministic failure: {err:?}");
        assert_eq!(code_requests.load(Ordering::SeqCst), 0);
        handle.stop().unwrap();
    }

    /// Builds a self-consistent, IPA-valid `SaltWitness` over `MemStore` containing one valid
    /// `(20, 72)` contract account referencing `codehash` (an arbitrary hash nonexistent on RPC).
    fn forged_ipa_witness_with_codehash(codehash: B256) -> SaltWitness {
        use alloy_primitives::{Address, U256};
        use salt::{MemStore, SaltKey, SaltValue, StateRoot, StateUpdates, hasher};
        use stateless_core::data_types::{Account, PlainKey, PlainValue};

        let plain_key = PlainKey::Account(Address::from([0x42; 20])).encode();
        let plain_val = PlainValue::Account(Account {
            nonce: 1,
            balance: U256::ZERO,
            codehash: Some(codehash),
        })
        .encode();
        let salt_key = SaltKey::from((hasher::bucket_id(&plain_key), 0));
        let salt_val = SaltValue::new(&plain_key, &plain_val);

        let store = MemStore::new();
        let updates = StateUpdates { data: [(salt_key, (None, Some(salt_val)))].into() };
        store.update_state(updates.clone());
        let (_, trie_updates) = StateRoot::new(&store).update_fin(&updates).unwrap();
        store.update_trie(trie_updates);
        let witness = SaltWitness::create(&[salt_key], &store).unwrap();
        assert!(
            VerifiedWitness::verify(witness.clone()).is_ok(),
            "forged witness must be IPA- and policy-valid"
        );
        witness
    }

    /// A self-consistent, IPA-valid witness over a forged fake `state_root` containing a
    /// nonexistent `codehash` must be rejected before issuing any `eth_getCodeByHash` RPCs —
    /// both when `expected_parent_state_root` is pre-populated (from `ValidatorFetcher`), when
    /// `ValidatorProcessor` resolves it on demand, and end-to-end through `ValidatorFetcher`
    /// (also verifying consecutive fetches hit the parent-root cache).
    #[tokio::test]
    async fn processor_rejects_forged_root_witness_before_fetching_codes() {
        use std::sync::atomic::AtomicUsize;

        use jsonrpsee::server::ServerConfigBuilder;
        use jsonrpsee_types::error::{CALL_EXECUTION_FAILED_CODE, ErrorObject};
        use stateless_common::{WitnessRequestKeys, encode_witness_response};
        use stateless_core::ContractStore;
        use stateless_test_utils::{
            fixtures::TestFixtures,
            mock_rpc::{parse_hex_u64, serve_with_config},
        };

        let fx = TestFixtures::synthetic_shared();
        let paired = fx.paired_blocks();
        assert!(paired.len() >= 2, "need at least two consecutive paired synthetic blocks");
        let (parent_num, parent_hash) = paired[0];
        let (child_num, child_hash) = paired[1];
        let child_block = fx.blocks[&child_hash].clone();
        assert_eq!(child_block.header.parent_hash, parent_hash);
        let real_parent_root = fx.blocks[&parent_hash].header.state_root;

        let fake_codehash = B256::repeat_byte(0xEE);
        let forged_witness = forged_ipa_witness_with_codehash(fake_codehash);
        assert_ne!(B256::from(forged_witness.state_root().unwrap()), real_parent_root);

        struct MockCtx {
            fx: &'static TestFixtures,
            forged_for: BlockHash,
            forged_witness: SaltWitness,
            code_requests: Arc<AtomicUsize>,
            header_by_hash_requests: Arc<AtomicUsize>,
        }

        let code_requests = Arc::new(AtomicUsize::new(0));
        let header_by_hash_requests = Arc::new(AtomicUsize::new(0));
        let ctx = MockCtx {
            fx,
            forged_for: child_hash,
            forged_witness: forged_witness.clone(),
            code_requests: Arc::clone(&code_requests),
            header_by_hash_requests: Arc::clone(&header_by_hash_requests),
        };
        let (handle, url) =
            serve_with_config(ServerConfigBuilder::default().build(), ctx, |module| {
                module
                    .register_method("eth_getHeaderByNumber", |params, ctx, _| {
                        let (hex_num,): (String,) = params.parse()?;
                        let n = parse_hex_u64(&hex_num);
                        let hash = ctx.fx.block_numbers.get(&n).ok_or_else(|| {
                            ErrorObject::owned(
                                CALL_EXECUTION_FAILED_CODE,
                                format!("block {n} not found"),
                                None::<()>,
                            )
                        })?;
                        Ok::<_, ErrorObject<'static>>(ctx.fx.blocks[hash].header.clone())
                    })
                    .unwrap();
                module
                    .register_method("eth_getHeaderByHash", |params, ctx, _| {
                        ctx.header_by_hash_requests.fetch_add(1, Ordering::SeqCst);
                        let (hash,): (B256,) = params.parse()?;
                        let block =
                            ctx.fx.blocks.get(&BlockHash::from(hash.0)).ok_or_else(|| {
                                ErrorObject::owned(
                                    CALL_EXECUTION_FAILED_CODE,
                                    format!("header {hash} not found"),
                                    None::<()>,
                                )
                            })?;
                        Ok::<_, ErrorObject<'static>>(block.header.clone())
                    })
                    .unwrap();
                module
                    .register_method("eth_getBlockByHash", |params, ctx, _| {
                        let (hash, _full): (B256, bool) = params.parse()?;
                        let block =
                            ctx.fx.blocks.get(&BlockHash::from(hash.0)).ok_or_else(|| {
                                ErrorObject::owned(
                                    CALL_EXECUTION_FAILED_CODE,
                                    format!("block {hash} not found"),
                                    None::<()>,
                                )
                            })?;
                        Ok::<_, ErrorObject<'static>>(block.clone())
                    })
                    .unwrap();
                module
                    .register_method("mega_getBlockWitness", |params, ctx, _| {
                        let (keys,): (WitnessRequestKeys,) = params.parse()?;
                        let hash = BlockHash::from(keys.block_hash.0);
                        let salt_witness = if hash == ctx.forged_for {
                            ctx.forged_witness.clone()
                        } else {
                            ctx.fx.salt_witnesses[&hash].clone()
                        };
                        let mpt_witness: MptWitness = ctx.fx.mpt_witness(&hash);
                        encode_witness_response(&salt_witness, &mpt_witness).map_err(|e| {
                            ErrorObject::owned(
                                CALL_EXECUTION_FAILED_CODE,
                                e.to_string(),
                                None::<()>,
                            )
                        })
                    })
                    .unwrap();
                module
                    .register_method("eth_getCodeByHash", |_, ctx, _| {
                        ctx.code_requests.fetch_add(1, Ordering::SeqCst);
                        // Returning `"0x"` triggers infinite retry if reached with `deadline =
                        // None`.
                        Ok::<alloy_primitives::Bytes, ErrorObject<'static>>(Default::default())
                    })
                    .unwrap();
            })
            .await;

        let tmp = tempfile::tempdir().unwrap();
        let db = Arc::new(crate::ValidatorDB::new(tmp.path().join("validator.redb")).unwrap());
        let rpc_client = Arc::new(RpcClient::new(&[url.as_str()], &[url.as_str()]).unwrap());
        let processor = ValidatorProcessor {
            chain_spec: Arc::new(ChainSpec::from_genesis(fx.load_genesis().unwrap())),
            contract_cache: Arc::new(ContractCache::new(db as Arc<dyn ContractStore>)),
            rpc_client: Arc::clone(&rpc_client),
        };

        // 1. Pre-populated `expected_parent_state_root`: fails immediately with zero code RPCs.
        let task = ValidationTask {
            block: child_block.clone(),
            salt_witness: forged_witness.clone(),
            mpt_witness: fx.mpt_witness(&child_hash),
            expected_parent_state_root: Some(real_parent_root),
        };
        let err = tokio::time::timeout(Duration::from_secs(5), processor.process(task))
            .await
            .expect("must not hang on forged root")
            .unwrap_err();
        assert!(!err.transient, "fake-root witness must halt deterministically: {err:?}");
        assert!(err.error.contains("State root mismatch"), "unexpected error: {err}");
        assert_eq!(code_requests.load(Ordering::SeqCst), 0);
        assert_eq!(header_by_hash_requests.load(Ordering::SeqCst), 0);

        // 2. Omitted `expected_parent_state_root`: processor resolves parent header on demand and
        //    still rejects before any `eth_getCodeByHash` call.
        let task_unanchored = ValidationTask {
            block: child_block,
            salt_witness: forged_witness,
            mpt_witness: fx.mpt_witness(&child_hash),
            expected_parent_state_root: None,
        };
        let err = tokio::time::timeout(Duration::from_secs(5), processor.process(task_unanchored))
            .await
            .expect("must not hang when resolving parent on demand")
            .unwrap_err();
        assert!(!err.transient, "fake-root witness must halt deterministically: {err:?}");
        assert!(err.error.contains("State root mismatch"), "unexpected error: {err}");
        assert_eq!(code_requests.load(Ordering::SeqCst), 0);
        assert_eq!(header_by_hash_requests.load(Ordering::SeqCst), 1);

        // 3. End-to-end via `ValidatorFetcher`: fetching `parent_num` populates the parent-root
        //    cache so fetching `child_num` hits the cache (0 extra `eth_getHeaderByHash`), and
        //    processing the forged witness halts immediately with 0 `eth_getCodeByHash` calls.
        let fetcher = ValidatorFetcher::new(rpc_client, None);
        let _parent_task = fetcher.fetch(parent_num).await.unwrap();
        let headers_before_child = header_by_hash_requests.load(Ordering::SeqCst);
        let child_task = fetcher.fetch(child_num).await.unwrap();
        assert_eq!(child_task.expected_parent_state_root, Some(real_parent_root));
        assert_eq!(
            header_by_hash_requests.load(Ordering::SeqCst),
            headers_before_child,
            "consecutive fetch must resolve parent state root from cache without an extra RPC",
        );

        let err = tokio::time::timeout(Duration::from_secs(5), processor.process(child_task))
            .await
            .expect("must not hang end-to-end")
            .unwrap_err();
        assert!(!err.transient, "fake-root witness must halt deterministically: {err:?}");
        assert!(err.error.contains("State root mismatch"), "unexpected error: {err}");
        assert_eq!(code_requests.load(Ordering::SeqCst), 0);

        handle.stop().unwrap();
    }

    /// Defense-in-depth: even when `verified.state_root()` matches `expected_parent_state_root`,
    /// an unresponsive `eth_getCodeByHash` returning `"0x"` (e.g. reorg-pruned bytecode or
    /// prolonged RPC lag) must time out cleanly as a transient `Retry` instead of hanging forever.
    #[tokio::test]
    async fn processor_bounds_code_fetch_and_classifies_timeout_as_transient() {
        use std::sync::atomic::AtomicUsize;

        use jsonrpsee::server::ServerConfigBuilder;
        use jsonrpsee_types::error::ErrorObject;
        use stateless_common::{BackoffPolicy, RpcClientConfig};
        use stateless_core::ContractStore;
        use stateless_test_utils::{fixtures::TestFixtures, mock_rpc::serve_with_config};

        let fx = TestFixtures::synthetic_shared();
        let (_, hash) = *fx.paired_blocks().first().expect("paired synthetic fixtures");
        let witness = forged_ipa_witness_with_codehash(B256::repeat_byte(0xDD));
        let witness_root = B256::from(witness.state_root().unwrap());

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

        let rpc_config = RpcClientConfig {
            rpc_retry: BackoffPolicy::new(Duration::from_millis(10), Duration::from_millis(20)),
            per_attempt_timeout: Duration::from_secs(1),
            ..RpcClientConfig::validator()
        };
        let rpc_client = Arc::new(
            RpcClient::new_with_config(&[url.as_str()], &[url.as_str()], rpc_config, None).unwrap(),
        );
        let tmp = tempfile::tempdir().unwrap();
        let db = Arc::new(crate::ValidatorDB::new(tmp.path().join("validator.redb")).unwrap());
        let processor = ValidatorProcessor {
            chain_spec: Arc::new(ChainSpec::from_genesis(fx.load_genesis().unwrap())),
            contract_cache: Arc::new(ContractCache::new(db as Arc<dyn ContractStore>)),
            rpc_client,
        };

        let task = ValidationTask {
            block: fx.blocks[&hash].clone(),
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
