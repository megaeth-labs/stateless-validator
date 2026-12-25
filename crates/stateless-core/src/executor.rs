//! Block execution and transaction replay for stateless validation.
//!
//! This module provides the core execution logic for validating blocks in a stateless
//! manner. It handles EVM environment setup, transaction replay, and state change
//! computation that feeds into the broader validation pipeline.
//!
//! ## Key Functions
//!
//! - [`validate_block`]: Main validation entry point that orchestrates witness verification,
//!   transaction replay, and state root comparison
//! - [`validate_block_deriving_updates`]: Variant returning the replay-derived SALT state updates
//!   for embedders that compare against an independently verified per-block changeset
//! - [`start_traced_executor`]: Shared stepwise executor prologue (environment derivation,
//!   inspector-enabled `mega-executor` setup, and pre-execution system calls) for tracing callers
//! - [`replay_block`]: Replays block transactions to compute state changes
//!
//! [`replay_block`] / [`validate_block`] are generic over [`BlockInput`], the minimal block
//! projection they consume (the in-repo impl is the RPC `Block`; embedders supply their own).
//!
//! ## Validation Process
//!
//! 1. Verify witness proof against previous state root
//! 2. Create witness database for transaction execution
//! 3. Replay all transactions in the block using EVM
//! 4. Compute new state root from execution results
//! 5. Compare computed state root with claimed state root
//!
//! The module integrates with the Salt witness system for state reconstruction
//! and uses Revm for transaction execution.

use std::{boxed::Box, collections::BTreeMap, fmt::Debug, format, string::ToString, vec::Vec};

use alloy_consensus::transaction::Recovered;
use alloy_evm::block::BlockExecutor;
use alloy_primitives::{
    Bloom, keccak256,
    map::{AddressMap, B256Map, HashMap},
};
use alloy_rpc_types_eth::{Block, BlockTransactions};
use mega_evm::{ExternalEnvTypes, ExternalEnvs, MegaContext};
use mega_executor::{
    BlockExecutorFor, ChainConfig, EnvDerivationError, ExecutorConfigError, ReplayBlockError,
    ReplayOptions, derive_block_env_from_header, new_block_executor_with_inspector,
    replay_block_on_state, roots,
};
use op_alloy_consensus::OpTxEnvelope;
use op_alloy_rpc_types::Transaction as OpTransaction;
use revm::{
    DatabaseRef,
    database::{
        State,
        states::{BundleAccount, StateBuilder, bundle_state::BundleRetention},
    },
    primitives::{B256, KECCAK_EMPTY, U256},
    state::Bytecode,
};
use salt::{
    BucketMeta, EphemeralSaltState, METADATA_KEYS_RANGE, SaltValue, SaltWitness, StateRoot,
    StateUpdates, Witness, constant::MIN_BUCKET_SIZE,
};
use thiserror::Error;
use tracing::debug;

use crate::{
    data_types::{Account, PlainKey, PlainValue, collect_code_hashes, is_valid_plain_kv},
    evm_database::{WitnessDatabase, WitnessDatabaseError, WitnessExternalEnv},
    withdrawals::{self, ADDRESS_L2_TO_L1_MESSAGE_PASSER, MptWitness},
};

/// Errors that can occur during block validation.
#[derive(Debug, Error)]
pub enum ValidationError {
    #[error("Witness proof verification failed: {0}")]
    WitnessVerificationFailed(#[source] salt::ProofError),

    #[error("Failed to validate changes to the withdrawal contract: {0}")]
    WithdrawalValidationFailed(#[source] withdrawals::WithdrawalValidationError),

    #[error("Failed to construct mega-evm environment oracle: {0}")]
    EnvOracleConstructionFailed(#[source] WitnessDatabaseError),

    #[error("Expecting full transaction data, only found hashes")]
    BlockIncomplete,

    #[error("Failed to derive block execution environment: {0}")]
    EnvDerivationFailed(#[source] EnvDerivationError),

    #[error("Invalid block executor configuration: {0}")]
    ExecutorConfigInvalid(#[source] ExecutorConfigError),

    #[error("Block replay failed during transaction execution: {0}")]
    BlockReplayFailed(#[source] alloy_evm::block::BlockExecutionError),

    #[error("Failed to update salt state: {0}")]
    StateUpdateFailed(#[source] salt::SaltError),

    #[error("Failed to update salt trie: {0}")]
    TrieUpdateFailed(#[source] salt::SaltError),

    #[error("Pre-state root mismatch: expecting {expected:?}, got {actual:?}")]
    PreStateRootMismatch {
        /// The post-state root of the parent block
        expected: B256,
        /// The pre-state root of the witness
        actual: B256,
    },

    #[error("Pre-withdrawals root mismatch: expecting {expected:?}, got {actual:?}")]
    PreWithdrawalsRootMismatch {
        /// The post-withdrawals root of the parent block
        expected: B256,
        /// The pre-withdrawals root of the witness
        actual: B256,
    },

    #[error("State root mismatch: claimed {claimed}, got {actual}")]
    StateRootMismatch {
        /// The computed state root from transaction execution
        actual: B256,
        /// The claimed state root from the block header
        claimed: B256,
    },

    #[error("Receipts root mismatch: claimed {claimed}, got {actual}")]
    ReceiptsRootMismatch {
        /// The computed receipts root from transaction execution
        actual: B256,
        /// The claimed receipts root from the block header
        claimed: B256,
    },

    #[error("Logs bloom mismatch: claimed {claimed}, got {actual}")]
    LogsBloomMismatch {
        /// The computed logs bloom from transaction execution
        actual: Box<Bloom>,
        /// The claimed logs bloom from the block header
        claimed: Box<Bloom>,
    },

    #[error("Gas used mismatch: claimed {claimed}, got {actual}")]
    GasUsedMismatch {
        /// The computed gas used from transaction execution
        actual: u64,
        /// The claimed gas used from the block header
        claimed: u64,
    },
}

impl From<ReplayBlockError> for ValidationError {
    fn from(err: ReplayBlockError) -> Self {
        match err {
            ReplayBlockError::Config(e) => Self::ExecutorConfigInvalid(e),
            ReplayBlockError::Execution(e) => Self::BlockReplayFailed(e),
        }
    }
}

/// Results from executing block transactions.
///
/// Contains the computed values needed to verify block header fields.
#[derive(Debug, Clone)]
pub struct BlockExecutionOutput {
    /// The computed receipts root from transaction execution
    pub receipts_root: B256,
    /// The aggregated logs bloom from all receipts
    pub logs_bloom: Bloom,
    /// The total gas used by all transactions
    pub gas_used: u64,
    /// Number of accounts/storage slots read during execution
    pub state_reads: usize,
    /// Number of accounts/storage slots changed
    pub state_writes: usize,
}

/// Statistics collected during block validation for metrics.
///
/// The `*_time` fields are measured with `std::time::Instant` and are always `0.0` in
/// `no_std` builds (no monotonic clock available). Consumers that meter or log these
/// values should treat `0.0` as "not measured" when running without the `std` feature.
#[derive(Debug, Clone, Default)]
pub struct ValidationStats {
    /// Number of accounts/storage slots read during execution
    pub state_reads: usize,
    /// Number of accounts/storage slots changed
    pub state_writes: usize,
    /// Time spent verifying the witness proof (seconds; `0.0` in `no_std` builds)
    pub witness_verification_time: f64,
    /// Time spent replaying block transactions (seconds; `0.0` in `no_std` builds)
    pub block_replay_time: f64,
    /// Time spent updating SALT state (seconds; `0.0` in `no_std` builds).
    ///
    /// In [`validate_block`] this covers deriving the state updates **and** the SALT trie root
    /// update; in [`validate_block_deriving_updates`] it covers only the state-update derivation
    /// (no trie math happens there).
    pub salt_update_time: f64,
}

/// Caller policy for [`validate_block_deriving_updates`]: how the witnesses are bound to the
/// canonical chain before the derived updates are handed back.
///
/// Both witness proofs are always verified (the SALT witness's IPA proof, the MPT witness's
/// Merkle proof); the anchor is an *additional* binding. Build with [`Self::anchored`] — the
/// standard form — or [`Self::unanchored`], an explicit opt-out; there is deliberately no
/// `Default`, so skipping the parent binding must be spelled out at the call site.
#[derive(Debug, Clone)]
#[non_exhaustive]
pub struct ValidationOptions {
    /// When set (via [`Self::anchored`]), require each witness's own pre-root to equal the
    /// parent block's matching post root before any other work: the SALT witness's state root
    /// against [`ParentAnchor::state_root`] (failing with
    /// [`ValidationError::PreStateRootMismatch`]), then the MPT witness's storage root against
    /// [`ParentAnchor::withdrawals_root`] (failing with
    /// [`ValidationError::PreWithdrawalsRootMismatch`]).
    ///
    /// This is the only check that binds the MPT witness's *pre*-state to the chain:
    /// [`MptWitness::verify`] proves the witness against its own claimed `storage_root` and
    /// binds the *post* root to the block header, which exposes a fabricated pre-state only
    /// when the fabrication survives into the post root — a fabrication confined to slots
    /// this block rewrites converges to the correct post root and passes verify. The anchor
    /// also fails fast, before any replay work, with the precise pre-root diagnosis rather
    /// than a post-root error that reads like a replay fault.
    pub parent_anchor: Option<ParentAnchor>,
}

/// The parent block's post-root pair that [`validate_block_deriving_updates`] anchors the witnesses
/// to — the same `(state root, withdrawals root)` pair the standalone pipeline's continuity
/// check enforces between consecutive blocks.
///
/// The pair is anchored atomically: real callers take both roots from the same parent header
/// (or stored block meta) and never hold one without the other, so there is deliberately no
/// way to anchor half of it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ParentAnchor {
    /// The parent block's post state root, matched against the SALT witness's own root.
    pub state_root: B256,
    /// The parent block's post withdrawals root, matched against the MPT witness's storage
    /// root.
    pub withdrawals_root: B256,
}

impl ValidationOptions {
    /// Anchors both witnesses to the parent block's post-root pair — the standard way to
    /// build the options (see [`Self::parent_anchor`]).
    pub fn anchored(state_root: B256, withdrawals_root: B256) -> Self {
        Self { parent_anchor: Some(ParentAnchor { state_root, withdrawals_root }) }
    }

    /// No parent anchoring: the returned updates are bound to the canonical chain only by
    /// the caller's own changeset comparison. Reserve this for callers that genuinely lack
    /// a parent header — skipping the anchor is deliberately spelled out, never a default.
    pub fn unanchored() -> Self {
        Self { parent_anchor: None }
    }
}

/// The stepwise block executor [`start_traced_executor`] produces: a `mega_executor` block
/// executor borrowing the caller's [`ChainConfig`] and `state` with `inspector` enabled.
pub type TracedExecutor<'a, 'c, DB, Ext, I> = BlockExecutorFor<'a, 'c, DB, Ext, I>;

/// Derives the block environment from `header`, creates a stepwise `MegaBlockExecutor` with
/// `inspector` enabled, and applies pre-execution changes.
///
/// Shared prologue for stepwise tracing callers (such as `debug-trace-server`) that need
/// per-transaction execution control, pre-commit DB reads, and active inspector watchdogs across
/// prefix transactions.
pub fn start_traced_executor<'a, 'c, DB, Ext, I>(
    chain_config: &'c ChainConfig,
    header: &alloy_consensus::Header,
    state: &'a mut State<DB>,
    ext_envs: ExternalEnvs<Ext>,
    inspector: I,
) -> Result<TracedExecutor<'a, 'c, DB, Ext, I>, ValidationError>
where
    DB: alloy_evm::Database,
    Ext: ExternalEnvTypes,
    I: revm::Inspector<MegaContext<&'a mut State<DB>, Ext>>,
{
    let env = derive_block_env_from_header(header, chain_config)
        .map_err(ValidationError::EnvDerivationFailed)?;
    let mut executor =
        new_block_executor_with_inspector(&env, chain_config, state, ext_envs, None, inspector)
            .map_err(ValidationError::ExecutorConfigInvalid)?;
    executor.apply_pre_execution_changes().map_err(ValidationError::BlockReplayFailed)?;
    Ok(executor)
}

/// Minimal projection of a block that [`replay_block`] / [`validate_block`] need: the consensus
/// header (every execution/validation field lives there), the block hash (diagnostics only), and
/// the recovered `(transaction, sender)` pairs.
///
/// Abstracting over this lets the same replay path consume either an RPC
/// [`Block<OpTransaction>`] (standalone validator, debug-trace-server) or a host's
/// already-recovered block, without a per-tx rebuild into RPC form. The trait is dependency-clean:
/// the only impl here is for the RPC block; reth-backed impls live in the embedder that already
/// depends on reth.
pub trait BlockInput {
    /// The consensus header carrying all replay/validation fields.
    fn consensus_header(&self) -> &alloy_consensus::Header;
    /// The block hash (used only for diagnostics).
    fn block_hash(&self) -> B256;
    /// Whether full transaction bodies are present. An RPC block carrying only hashes returns
    /// `false`, which [`replay_block`] maps to [`ValidationError::BlockIncomplete`].
    fn is_complete(&self) -> bool;
    /// Recovered `(transaction, sender)` pairs, borrowed — no clone, no signature re-recovery.
    ///
    /// Callers must check [`Self::is_complete`] first: an incomplete block yields an empty
    /// iterator here, not an error.
    fn txs_recovered(&self) -> impl Iterator<Item = Recovered<&OpTxEnvelope>> + '_;
}

impl BlockInput for Block<OpTransaction> {
    fn consensus_header(&self) -> &alloy_consensus::Header {
        &self.header.inner
    }

    fn block_hash(&self) -> B256 {
        self.header.hash
    }

    fn is_complete(&self) -> bool {
        matches!(self.transactions, BlockTransactions::Full(_))
    }

    fn txs_recovered(&self) -> impl Iterator<Item = Recovered<&OpTxEnvelope>> + '_ {
        // Borrow each `Recovered<OpTxEnvelope>` in place via `as_recovered_ref()` — clone-free.
        // The hashes-only case yields `&[]`, but `is_complete()` is checked first so it surfaces
        // as `BlockIncomplete`.
        let full = match &self.transactions {
            BlockTransactions::Full(txs) => txs.as_slice(),
            _ => &[],
        };
        full.iter().map(|tx| tx.inner.inner.as_recovered_ref())
    }
}

/// Replays all transactions in a block to compute state changes.
///
/// This function executes each transaction in the block using the EVM, collecting
/// all state changes (account updates and storage modifications) and returning
/// them as key-value pairs for state root computation.
///
/// # Arguments
///
/// * `chain_config` - Chain configuration defining hardforks and fee parameters
/// * `block` - Block containing full transaction data to replay
/// * `db` - Witness database providing the necessary state data for execution
/// * `ext_envs` - External environments (SALT bucket capacities + oracle) for execution
///
/// # Returns
///
/// Returns a tuple containing:
/// - A `HashMap` of cached account states from transaction execution
/// - A `BlockExecutionOutput` with receipts root, logs bloom, and gas used
///
/// # Errors
///
/// - `ValidationError::BlockIncomplete` if the block contains only transaction hashes
/// - `ValidationError::EnvDerivationFailed` if the block header environment cannot be derived
/// - `ValidationError::ExecutorConfigInvalid` if the environment does not fit `chain_config`
/// - `ValidationError::BlockReplayFailed` if transaction execution fails
///
/// # Security
///
/// Low-level replay helper that trusts `db` and `ext_envs` without verifying witness proofs or
/// header post-roots. Callers consuming untrusted witnesses MUST verify them first via
/// [`VerifiedWitness::verify`] (or use [`validate_block`],
/// [`validate_block_with_verified_witness`], or [`validate_block_deriving_updates`]) — otherwise
/// pass a witness from a trusted source.
pub fn replay_block<B, DB, Ext, E>(
    chain_config: &ChainConfig,
    block: &B,
    db: &DB,
    ext_envs: ExternalEnvs<Ext>,
) -> Result<(AddressMap<BundleAccount>, BlockExecutionOutput), ValidationError>
where
    B: BlockInput,
    DB: DatabaseRef<Error = E> + Debug,
    Ext: ExternalEnvTypes,
    E: core::error::Error + Send + Sync + 'static,
{
    // A block carrying only transaction hashes can't be replayed.
    if !block.is_complete() {
        return Err(ValidationError::BlockIncomplete);
    }
    let header = block.consensus_header();
    let env = derive_block_env_from_header(header, chain_config)
        .map_err(ValidationError::EnvDerivationFailed)?;

    // Setup execution environment
    let mut state = StateBuilder::new().with_database_ref(db).with_bundle_update().build();
    debug!(
        block_number = header.number,
        block_hash = ?block.block_hash(),
        hardfork = ?env.active_hardfork,
        "Replay block"
    );

    let outcome = replay_block_on_state(
        &env,
        chain_config,
        &mut state,
        Some(BundleRetention::PlainState),
        ext_envs,
        block.txs_recovered(),
        &ReplayOptions::default(),
    )?;

    let logs_bloom = roots::calculate_logs_bloom(&outcome.receipts);
    let gas_used = outcome.gas_used;
    let receipts_root =
        roots::calculate_receipt_root(&outcome.receipts, chain_config, env.timestamp);

    let total_accessed: usize = state
        .cache
        .accounts
        .values()
        .map(|a| 1 + a.account.as_ref().map_or(0, |a| a.storage.len()))
        .sum();

    let state_writes: usize = state
        .bundle_state
        .state
        .values()
        .map(|a| {
            (a.info != a.original_info) as usize +
                a.storage.values().filter(|s| s.is_changed()).count()
        })
        .sum();

    Ok((
        state.bundle_state.state,
        BlockExecutionOutput {
            receipts_root,
            logs_bloom,
            gas_used,
            state_reads: total_accessed.saturating_sub(state_writes),
            state_writes,
        },
    ))
}

/// Extracts the withdrawal-contract storage updates (only changed slots) from the replayed
/// accounts, keyed by the hashed slot as [`MptWitness::verify`] expects.
fn withdrawal_storage(accounts: &AddressMap<BundleAccount>) -> B256Map<U256> {
    accounts
        .get(&ADDRESS_L2_TO_L1_MESSAGE_PASSER)
        .map(|a| {
            a.storage
                .iter()
                .filter(|(_, v)| v.previous_or_original_value != v.present_value)
                .map(|(&slot, v)| (keccak256(B256::from(slot)), v.present_value))
                .collect()
        })
        .unwrap_or_default()
}

/// Derives the canonical SALT [`StateUpdates`] for a block from the replayed account states,
/// by flattening Revm's `BundleAccount` format into plain key-value pairs and applying them to
/// an ephemeral SALT state built over the witness.
///
/// The result is the net `{key ↦ (old, new)}` map between the block's pre- and post-states —
/// the same map the SALT trie update consumes and the sequencer's `SaltDeltas` are derived from.
fn derive_state_updates(
    witness: &Witness,
    accounts: AddressMap<BundleAccount>,
) -> Result<StateUpdates, ValidationError> {
    // Flatten Revm's BundleAccount format into plain key-value pairs
    let mut kv_updates: BTreeMap<Vec<u8>, Option<Vec<u8>>> = BTreeMap::new();
    for (address, bundle_account) in accounts {
        if bundle_account.info != bundle_account.original_info {
            // Process account changes
            let account = bundle_account.info.map(|info| Account {
                nonce: info.nonce,
                balance: info.balance,
                codehash: (info.code_hash != KECCAK_EMPTY).then_some(info.code_hash),
            });

            let account_key = PlainKey::Account(address).encode();
            let account_value = account.and_then(|account| {
                (!account.is_empty()).then(|| PlainValue::Account(account).encode())
            });
            kv_updates.insert(account_key, account_value);
        }

        // Process storage changes
        for (slot, value) in bundle_account.storage {
            if value.previous_or_original_value != value.present_value {
                let storage_key =
                    PlainKey::Storage(address, B256::new(slot.to_be_bytes())).encode();
                let storage_value = (!value.present_value.is_zero())
                    .then(|| PlainValue::Storage(value.present_value).encode());
                kv_updates.insert(storage_key, storage_value);
            }
        }
    }

    // Update the SALT state: Apply updates first, then inserts/deletes in deterministic key
    // order (same as Witness::create). This ordering is critical: inserts/deletes may trigger
    // key displacement or bucket expansion, invalidating the witness's direct lookup table.
    let mut witness_state = EphemeralSaltState::new(witness);
    let mut state_updates = StateUpdates::default();
    let mut inserts_or_deletes = BTreeMap::new();

    for (plain_key, opt_plain_value) in kv_updates {
        if let (Ok(Some((salt_key, old_value))), Some(new_value)) =
            (witness_state.find(&plain_key), &opt_plain_value)
        {
            // Update operation: key exists and new value is not None
            witness_state.update_value(
                &mut state_updates,
                salt_key,
                Some(old_value),
                Some(SaltValue::new(&plain_key, new_value)),
            );
        } else {
            inserts_or_deletes.insert(plain_key, opt_plain_value);
        }
    }
    state_updates.merge(
        witness_state
            .update_fin(&inserts_or_deletes)
            .map_err(ValidationError::StateUpdateFailed)?,
    );

    Ok(state_updates)
}

/// Verifies the replayed block's outputs against the header's claims: the withdrawals root
/// (via the MPT witness over the changed withdrawal-contract slots), the receipts root, the
/// logs bloom, and the total gas used.
fn verify_replay_outputs(
    header: &alloy_consensus::Header,
    output: &BlockExecutionOutput,
    withdrawal_storage: B256Map<U256>,
    mpt_witness: &MptWitness,
) -> Result<(), ValidationError> {
    // Check if computed withdrawals root matches the claimed one
    mpt_witness
        .verify(header, withdrawal_storage)
        .map_err(ValidationError::WithdrawalValidationFailed)?;

    // Verify receipts root matches the block header
    if output.receipts_root != header.receipts_root {
        return Err(ValidationError::ReceiptsRootMismatch {
            actual: output.receipts_root,
            claimed: header.receipts_root,
        });
    }

    // Verify logs bloom matches the block header
    if output.logs_bloom != header.logs_bloom {
        return Err(ValidationError::LogsBloomMismatch {
            actual: Box::new(output.logs_bloom),
            claimed: Box::new(header.logs_bloom),
        });
    }

    // Verify gas used matches the block header
    if output.gas_used != header.gas_used {
        return Err(ValidationError::GasUsedMismatch {
            actual: output.gas_used,
            claimed: header.gas_used,
        });
    }

    Ok(())
}

/// Runs the fallible `f` and returns its success value together with the elapsed wall-clock
/// seconds — `0.0` in `no_std` builds, where no monotonic clock is available ("not
/// measured"). On error the elapsed time is discarded with the stage's result.
fn timed<T, E>(f: impl FnOnce() -> Result<T, E>) -> Result<(T, f64), E> {
    #[cfg(feature = "std")]
    let start = std::time::Instant::now();
    let result = f()?;
    #[cfg(feature = "std")]
    let elapsed = start.elapsed().as_secs_f64();
    #[cfg(not(feature = "std"))]
    let elapsed = 0.0_f64;
    Ok((result, elapsed))
}

/// A SALT [`Witness`] that has passed cryptographic proof verification ([`Witness::verify_with`]
/// with [`is_valid_plain_kv`]) and EVM metadata capacity floor checks.
///
/// The inner [`Witness`] is private so callers that inspect the witness before full block replay
/// (e.g. extracting code hashes to fetch bytecodes asynchronously) call [`Self::verify`] once and
/// pass the token into [`validate_block_with_verified_witness`] without re-running IPA
/// verification.
#[derive(Debug, Clone)]
pub struct VerifiedWitness {
    witness: Witness,
    state_root: B256,
    verification_time: f64,
}

impl VerifiedWitness {
    /// Verifies `salt_witness` cryptographically and structurally before any consumer reads its
    /// metadata, code hashes, or EVM state entries.
    pub fn verify(salt_witness: SaltWitness) -> Result<Self, ValidationError> {
        let ((witness, state_root), verification_time) = timed(|| {
            let witness = Witness::from(salt_witness);
            witness
                .verify_with(is_valid_plain_kv)
                .map_err(ValidationError::WitnessVerificationFailed)?;
            validate_metadata_capacities(&witness.salt_witness)
                .map_err(ValidationError::WitnessVerificationFailed)?;
            let state_root = B256::from(
                witness.state_root().map_err(ValidationError::WitnessVerificationFailed)?,
            );
            Ok::<_, ValidationError>((witness, state_root))
        })?;

        Ok(Self { witness, state_root, verification_time })
    }

    /// Returns the root commitment this witness proved against.
    ///
    /// Proof verification establishes that the witnessed entries are consistent with this root,
    /// not that the root belongs to the canonical chain; callers MUST bind it to the canonical
    /// parent block (e.g., via a continuity check or [`ParentAnchor`]).
    pub const fn state_root(&self) -> B256 {
        self.state_root
    }

    /// Returns distinct, sorted contract code hashes referenced by verified account entries.
    pub fn code_hashes(&self) -> Vec<B256> {
        collect_code_hashes(&self.witness.salt_witness.kvs)
    }
}

/// Validates the EVM-layer metadata invariant that `salt` is agnostic to: every metadata bucket
/// capacity must be at least `MIN_BUCKET_SIZE` (required by `mega-evm`).
fn validate_metadata_capacities(salt_witness: &SaltWitness) -> Result<(), salt::ProofError> {
    for (&key, opt_val) in salt_witness.kvs.range(METADATA_KEYS_RANGE) {
        let Some(val) = opt_val else {
            return Err(salt::ProofError::StateReadError {
                reason: format!("missing metadata value at {key:?}"),
            });
        };
        let meta = BucketMeta::try_from(val)
            .map_err(|e| salt::ProofError::StateReadError { reason: e.to_string() })?;
        if meta.capacity < MIN_BUCKET_SIZE as u64 {
            return Err(salt::ProofError::StateReadError {
                reason: format!(
                    "bucket capacity {} below MIN_BUCKET_SIZE at {key:?}",
                    meta.capacity
                ),
            });
        }
    }
    Ok(())
}

/// Output of [`replay_verified`], the replay stage shared by
/// [`validate_block_with_verified_witness`] and [`validate_block_deriving_updates`].
struct VerifiedReplay {
    /// The proof-verified witness the block was replayed over.
    witness: Witness,
    /// Net per-account state changes from the replay.
    accounts: AddressMap<BundleAccount>,
    /// Execution outputs claimed by the header, plus state access counts.
    output: BlockExecutionOutput,
    /// Stats for the completed stages; [`ValidationStats::salt_update_time`] is left `0.0`
    /// for the caller's own final stage.
    stats: ValidationStats,
}

/// Constructs the external environment and replays the block's transactions over an already
/// [`VerifiedWitness`], enforcing strict verify-before-consume ordering. Callers gate on
/// [`BlockInput::is_complete`] first.
fn replay_verified<B: BlockInput>(
    chain_config: &ChainConfig,
    block: &B,
    verified: VerifiedWitness,
    contracts: &HashMap<B256, Bytecode>,
) -> Result<VerifiedReplay, ValidationError> {
    let header = block.consensus_header();
    let VerifiedWitness { witness, verification_time: witness_verification_time, .. } = verified;

    // Construct external environment oracle strictly after witness verification.
    let ext_envs = WitnessExternalEnv::new(&witness.salt_witness)
        .map_err(ValidationError::EnvOracleConstructionFailed)?
        .into_external_envs();

    // Replay block transactions
    let ((accounts, output), block_replay_time) = timed(|| {
        let witness_db = WitnessDatabase { header, witness: &witness, contracts };
        replay_block(chain_config, block, &witness_db, ext_envs)
    })?;

    let stats = ValidationStats {
        state_reads: output.state_reads,
        state_writes: output.state_writes,
        witness_verification_time,
        block_replay_time,
        salt_update_time: 0.0,
    };
    Ok(VerifiedReplay { witness, accounts, output, stats })
}

/// Validates a block by creating a witness, replaying transactions, and comparing state roots.
///
/// This function performs the core validation logic:
/// 1. Creates a Witness from the provided SaltWitness
/// 2. Verifies the witness proof
/// 3. Replays the block transactions using the witness database
/// 4. Check if computed withdrawals root matches the claimed one
/// 5. Verify receipts root matches the block header
/// 6. Computes the new state root and compares it with the expected one
///
/// # Arguments
///
/// * `chain_config` - Chain configuration defining hardforks and fee parameters
/// * `block` - The block to validate containing transactions and header information
/// * `salt_witness` - The salt witness data needed for state validation
/// * `mpt_witness` - The MPT witness data for withdrawal verification
/// * `contracts` - Contract bytecode cache for transaction execution
///
/// # Returns
///
/// Returns `Ok(ValidationStats)` if validation succeeds, containing state access metrics.
/// Returns `Err(ValidationError)` with the specific validation failure.
pub fn validate_block<B: BlockInput>(
    chain_config: &ChainConfig,
    block: &B,
    salt_witness: SaltWitness,
    mpt_witness: MptWitness,
    contracts: &HashMap<B256, Bytecode>,
) -> Result<ValidationStats, ValidationError> {
    // A block carrying only transaction hashes can't be replayed — fail fast before paying
    // the witness proof verification. `replay_block` re-checks for direct callers.
    if !block.is_complete() {
        return Err(ValidationError::BlockIncomplete);
    }

    let verified = VerifiedWitness::verify(salt_witness)?;
    validate_block_with_verified_witness(chain_config, block, verified, mpt_witness, contracts)
}

/// Validates a block using an already-[`VerifiedWitness`], avoiding a second IPA verification
/// after callers verify the witness to extract contract code hashes.
pub fn validate_block_with_verified_witness<B: BlockInput>(
    chain_config: &ChainConfig,
    block: &B,
    verified: VerifiedWitness,
    mpt_witness: MptWitness,
    contracts: &HashMap<B256, Bytecode>,
) -> Result<ValidationStats, ValidationError> {
    if !block.is_complete() {
        return Err(ValidationError::BlockIncomplete);
    }
    let header = block.consensus_header();

    // Replay the block's transactions over the verified witness
    let VerifiedReplay { witness, accounts, output, mut stats } =
        replay_verified(chain_config, block, verified, contracts)?;

    // Extract and hash storage updates (only changed values)
    let withdrawal_storage = withdrawal_storage(&accounts);

    // Derive the net SALT state updates from the replayed accounts and roll them into the
    // trie to compute the post state root
    let (state_root, salt_update_time) = timed(|| {
        let state_updates = derive_state_updates(&witness, accounts)?;
        let (state_root, _) = StateRoot::new(&witness)
            .update_fin(&state_updates)
            .map_err(ValidationError::TrieUpdateFailed)?;
        Ok::<_, ValidationError>(state_root)
    })?;
    stats.salt_update_time = salt_update_time;

    // Verify the replayed outputs against the header's claims
    verify_replay_outputs(header, &output, withdrawal_storage, &mpt_witness)?;

    // Check if computed state root matches claimed state root
    let state_root = B256::from(state_root);
    if state_root != header.state_root {
        return Err(ValidationError::StateRootMismatch {
            actual: state_root,
            claimed: header.state_root,
        });
    }

    Ok(stats)
}

/// Validates a block by replaying its transactions over the witness and returning the derived
/// SALT [`StateUpdates`] instead of computing the post state root.
///
/// This is the entry point for embedders that already hold an independently verified per-block
/// changeset for the same block (e.g. a MegaETH full node, whose state sync persists the
/// sequencer's hash-verified `SaltDeltas`): comparing the returned net update map against that
/// changeset replaces the SALT trie/commitment recompute that [`validate_block`] performs.
///
/// Differences from [`validate_block`]:
/// - Returns the replay-derived [`StateUpdates`] (the net `{key ↦ (old, new)}` map between the
///   block's pre- and post-states); **no post state root is computed or checked** — the caller owns
///   that comparison. The map carries account and storage records only: newly deployed bytecode is
///   not derivable from it, so a changeset comparison does not cover the embedder's `codes` and
///   bytecode integrity must be enforced at ingest.
/// - [`ValidationOptions::parent_anchor`], when provided, is checked against both witnesses' own
///   pre-roots before any other work, anchoring them to the canonical parent block — see its field
///   docs for what each half binds and which error it raises.
///
/// Both witness proofs (the SALT witness's IPA proof before replay, the MPT witness's Merkle
/// proof on the replay outputs) are always verified, exactly as in [`validate_block`].
/// On success, [`ValidationStats::salt_update_time`] holds the state-update derivation time
/// (there is no trie update here).
pub fn validate_block_deriving_updates<B: BlockInput>(
    chain_config: &ChainConfig,
    block: &B,
    salt_witness: SaltWitness,
    mpt_witness: MptWitness,
    contracts: &HashMap<B256, Bytecode>,
    options: ValidationOptions,
) -> Result<(StateUpdates, ValidationStats), ValidationError> {
    // A block carrying only transaction hashes can't be replayed — fail fast before paying
    // the witness proof verification. `replay_block` re-checks for direct callers.
    if !block.is_complete() {
        return Err(ValidationError::BlockIncomplete);
    }
    let header = block.consensus_header();

    // Anchor both witnesses to the canonical parent block before any other work.
    if let Some(anchor) = options.parent_anchor {
        let actual = B256::from(
            salt_witness.state_root().map_err(ValidationError::WitnessVerificationFailed)?,
        );
        if actual != anchor.state_root {
            return Err(ValidationError::PreStateRootMismatch {
                expected: anchor.state_root,
                actual,
            });
        }
        if mpt_witness.storage_root != anchor.withdrawals_root {
            return Err(ValidationError::PreWithdrawalsRootMismatch {
                expected: anchor.withdrawals_root,
                actual: mpt_witness.storage_root,
            });
        }
    }

    // Verify the witness proof and replay the block's transactions over it
    let verified = VerifiedWitness::verify(salt_witness)?;
    let VerifiedReplay { witness, accounts, output, mut stats } =
        replay_verified(chain_config, block, verified, contracts)?;

    // Check the header's claims (withdrawals root, receipts root, logs bloom, gas used)
    // before the more expensive state-update derivation.
    verify_replay_outputs(header, &output, withdrawal_storage(&accounts), &mpt_witness)?;

    // Derive the net SALT state updates from the replayed accounts
    let (state_updates, salt_update_time) = timed(|| derive_state_updates(&witness, accounts))?;
    stats.salt_update_time = salt_update_time;

    Ok((state_updates, stats))
}

#[cfg(test)]
mod tests {
    use alloy_primitives::Address;
    use salt::{ProofError, SaltKey, bucket_metadata_key, hasher};
    use stateless_test_utils::fixtures::TestFixtures;
    #[cfg(not(feature = "test-bucket-resize"))]
    use stateless_test_utils::logging::init_test_logging;

    use super::*;

    /// Chain config for the mainnet fixtures. Parsed per call: the 1.8 KB genesis is noise
    /// next to the witness work every caller performs, and a memoizing `static` would need
    /// real-std machinery (`LazyLock`) that `no_std` test builds cannot name (see lib.rs).
    fn chain_config() -> ChainConfig {
        TestFixtures::mainnet_shared().load_chain_config().unwrap()
    }

    /// Runs [`validate_block_deriving_updates`] for one fixture block over the given witness.
    fn run_updates(
        fx: &TestFixtures,
        block: &Block<OpTransaction>,
        salt_witness: SaltWitness,
        hash: B256,
        options: ValidationOptions,
    ) -> Result<(StateUpdates, ValidationStats), ValidationError> {
        validate_block_deriving_updates(
            &chain_config(),
            block,
            salt_witness,
            fx.mpt_witness(&hash),
            &fx.contracts,
            options,
        )
    }

    /// Runs [`validate_block`] for one fixture block over the given witness.
    fn run_block(
        fx: &TestFixtures,
        block: &Block<OpTransaction>,
        salt_witness: SaltWitness,
        hash: B256,
    ) -> Result<ValidationStats, ValidationError> {
        validate_block(&chain_config(), block, salt_witness, fx.mpt_witness(&hash), &fx.contracts)
    }

    /// Empty-witness external env for tests that only exercise executor assembly.
    fn empty_ext_env() -> WitnessExternalEnv {
        WitnessExternalEnv::from_light_witness(&crate::LightWitness::default()).unwrap()
    }

    /// `start_traced_executor` derives block limits from the active hardfork (`EQUIVALENCE` when
    /// no MegaETH fork is active yet, capping block gas by the header's own limit, and the
    /// hardfork's limits once active) and completes the pre-execution prologue over an empty state.
    #[test]
    fn start_traced_executor_applies_hardfork_limits_and_pre_execution() {
        let config = chain_config();

        // No MegaETH hardfork scheduled yet (standard Isthmus base): EQUIVALENCE spec →
        // unlimited except the header's own gas limit.
        let pre_fork_config =
            ChainConfig { hardforks: mega_hardforks::MegaHardforkConfig::new(), ..config.clone() };
        let pre_fork = alloy_consensus::Header {
            timestamp: 0,
            gas_limit: 12_345,
            base_fee_per_gas: Some(1_000_000),
            parent_beacon_block_root: Some(B256::ZERO),
            ..alloy_consensus::Header::default()
        };
        let pre_env = derive_block_env_from_header(&pre_fork, &pre_fork_config).unwrap();
        assert_eq!(pre_env.active_hardfork, None);
        let mut state = StateBuilder::new()
            .with_database_ref(revm::database::EmptyDB::default())
            .with_bundle_update()
            .build();
        let pre_exec = start_traced_executor(
            &pre_fork_config,
            &pre_fork,
            &mut state,
            empty_ext_env().into_external_envs(),
            revm::inspector::NoOpInspector,
        )
        .expect("pre-fork executor prologue over an empty state must succeed");
        assert_eq!(
            pre_exec.block_limiter().limits,
            mega_executor::BlockLimits::no_limits().with_block_gas_limit(pre_fork.gas_limit),
        );
        drop(pre_exec);

        // Far-future timestamp: every hardfork scheduled by the fixture genesis is active.
        let post_fork = alloy_consensus::Header {
            timestamp: u64::MAX,
            gas_limit: 30_000_000,
            base_fee_per_gas: Some(1_000_000),
            parent_beacon_block_root: Some(B256::ZERO),
            ..alloy_consensus::Header::default()
        };
        let post_env = derive_block_env_from_header(&post_fork, &config).unwrap();
        assert!(post_env.active_hardfork.is_some());
        let mut state = StateBuilder::new()
            .with_database_ref(revm::database::EmptyDB::default())
            .with_bundle_update()
            .build();
        let post_exec = start_traced_executor(
            &config,
            &post_fork,
            &mut state,
            empty_ext_env().into_external_envs(),
            revm::inspector::NoOpInspector,
        )
        .expect("post-fork executor prologue over an empty state must succeed");
        let post_limits = post_exec.block_limiter().limits;
        assert_ne!(
            post_limits,
            mega_executor::BlockLimits::no_limits().with_block_gas_limit(post_fork.gas_limit),
        );
        assert_eq!(post_limits.block_gas_limit, post_fork.gas_limit);
        assert_eq!(
            post_limits.block_txs_data_limit,
            mega_evm::constants::mini_rex::BLOCK_DATA_LIMIT
        );
        assert_eq!(
            post_limits.block_kv_update_limit,
            mega_evm::constants::mini_rex::BLOCK_KV_UPDATE_LIMIT
        );
        assert_eq!(
            post_limits.block_state_growth_limit,
            mega_evm::constants::rex::BLOCK_STATE_GROWTH_LIMIT
        );
        assert_eq!(
            post_limits,
            mega_executor::BlockLimits::from_spec(post_env.spec_id(), post_fork.gas_limit),
        );
    }

    /// The fixture witness for `hash` with the first byte of one witnessed (non-metadata)
    /// value flipped, re-encoded through [`SaltValue::new`] so the entry stays structurally
    /// valid and nothing short of the proof check can notice.
    fn tampered_witness(fx: &TestFixtures, hash: B256) -> SaltWitness {
        let mut salt_witness = fx.salt_witnesses[&hash].clone();
        let value = salt_witness
            .kvs
            .iter_mut()
            .filter(|(key, _)| !METADATA_KEYS_RANGE.contains(key))
            .find_map(|(_, value)| value.as_mut().filter(|v| !v.value().is_empty()))
            .expect("fixture witness must hold a non-metadata value");
        let key = value.key().to_vec();
        let mut tampered = value.value().to_vec();
        tampered[0] ^= 0x01;
        *value = SaltValue::new(&key, &tampered);
        salt_witness
    }

    /// The first paired fixture block with its transactions stripped down to hashes only.
    fn hashes_only_block(fx: &TestFixtures) -> (B256, Block<OpTransaction>) {
        let (_, hash) = *fx.paired_blocks().first().expect("paired mainnet fixtures");
        let mut block = fx.blocks[&hash].clone();
        block.transactions = BlockTransactions::Hashes(Default::default());
        (hash, block)
    }

    /// Asserts that replay-derived `updates` reproduce the block header's state root when fed
    /// through the SALT trie update (read directly off the borrowed witness).
    #[cfg(not(feature = "test-bucket-resize"))]
    fn assert_updates_reproduce_state_root(
        salt_witness: &SaltWitness,
        updates: &StateUpdates,
        block: &Block<OpTransaction>,
        number: u64,
        hash: B256,
    ) {
        let (state_root, _) = StateRoot::new(salt_witness)
            .update_fin(updates)
            .unwrap_or_else(|e| panic!("trie update failed for {number} ({hash}): {e:?}"));
        assert_eq!(
            B256::from(state_root),
            block.consensus_header().state_root,
            "updates from {number} ({hash}) must reproduce the header state root"
        );
    }

    /// Locks the `BlockInput` projection for RPC blocks: completeness, hash/header passthrough,
    /// and clone-free recovered senders (including the empty projection of a hashes-only block).
    #[test]
    fn block_input_projection_for_rpc_block() {
        let fx = TestFixtures::mainnet_shared();
        let (number, hash) = *fx.paired_blocks().first().expect("paired mainnet fixtures");
        let block = &fx.blocks[&hash];

        assert!(block.is_complete());
        assert_eq!(BlockInput::block_hash(block), hash);
        assert_eq!(block.consensus_header().number, number);

        let BlockTransactions::Full(txs) = &block.transactions else {
            panic!("fixture block must carry full transactions");
        };
        assert_eq!(block.txs_recovered().count(), txs.len());
        for (recovered, tx) in block.txs_recovered().zip(txs) {
            assert_eq!(
                recovered.signer(),
                tx.inner.inner.signer(),
                "borrowed projection must keep the RPC-recovered sender"
            );
        }

        let mut hashes_only = block.clone();
        hashes_only.transactions = BlockTransactions::Hashes(Default::default());
        assert!(!hashes_only.is_complete());
        assert_eq!(hashes_only.txs_recovered().count(), 0);
    }

    /// A block carrying only transaction hashes must be rejected as `BlockIncomplete` by the
    /// `is_complete()` gate before any witness verification or replay work.
    #[test]
    fn validate_block_rejects_hashes_only_block() {
        let fx = TestFixtures::mainnet_shared();
        let (hash, block) = hashes_only_block(fx);

        let err = run_block(fx, &block, fx.salt_witnesses[&hash].clone(), hash).unwrap_err();
        assert!(matches!(err, ValidationError::BlockIncomplete), "{err:?}");
    }

    /// `validate_block` must succeed on every paired mainnet fixture. This is the full
    /// consensus surface against real headers — the post-state root, plus the withdrawals
    /// root, receipts root, logs bloom and `gas_used` that `verify_replay_outputs` checks —
    /// so a replayed value that stops matching what a mainnet header claims fails here.
    #[cfg(not(feature = "test-bucket-resize"))]
    #[test]
    fn validate_block_mainnet_fixtures() {
        let _logging = init_test_logging("stateless_core");
        let fx = TestFixtures::mainnet_shared();
        let paired = fx.paired_blocks();
        assert!(!paired.is_empty(), "no paired mainnet fixtures in test_data/mainnet.tar.zst");
        for (number, hash) in paired {
            let block = &fx.blocks[&hash];
            run_block(fx, block, fx.salt_witnesses[&hash].clone(), hash)
                .unwrap_or_else(|e| panic!("validate_block failed for {number} ({hash}): {e:?}"));
        }
    }

    /// `validate_block_deriving_updates` must succeed on every paired mainnet fixture — anchored to
    /// the parent whenever it is in the fixture set, the embedder's real call shape — and the
    /// returned updates must reproduce the header's state root when fed through the SALT trie
    /// update, locking its equivalence with the `validate_block` path the helpers were
    /// extracted from.
    #[cfg(not(feature = "test-bucket-resize"))]
    #[test]
    fn validate_block_deriving_updates_mainnet_fixtures() {
        let _logging = init_test_logging("stateless_core");
        let fx = TestFixtures::mainnet_shared();
        let paired = fx.paired_blocks();
        assert!(!paired.is_empty(), "no paired mainnet fixtures in test_data/mainnet.tar.zst");
        for (number, hash) in paired {
            let block = &fx.blocks[&hash];
            let options = match fx.blocks.get(&block.consensus_header().parent_hash) {
                Some(parent) => ValidationOptions::anchored(
                    parent.header.inner.state_root,
                    parent.header.inner.withdrawals_root.unwrap_or_else(|| {
                        panic!("parent of {number} ({hash}) lacks a withdrawals root")
                    }),
                ),
                None => ValidationOptions::unanchored(),
            };
            let (updates, stats) =
                run_updates(fx, block, fx.salt_witnesses[&hash].clone(), hash, options)
                    .unwrap_or_else(|e| {
                        panic!(
                            "validate_block_deriving_updates failed for {number} ({hash}): {e:?}"
                        )
                    });
            // `no_std` builds have no monotonic clock — every timing reads 0.0 ("not measured"),
            // so the timed-verification expectation only holds with `std` enabled.
            assert!(
                stats.witness_verification_time > 0.0 || cfg!(not(feature = "std")),
                "witness verification must be timed in std builds"
            );

            // Cross-check: the returned updates must yield the header's state root.
            assert_updates_reproduce_state_root(
                &fx.salt_witnesses[&hash],
                &updates,
                block,
                number,
                hash,
            );
        }
    }

    /// The parent anchor must match the parent header's post-root pair on every paired
    /// fixture, and reject a mismatch on either half with that half's error — before any
    /// witness verification or replay work.
    #[test]
    fn validate_block_deriving_updates_anchors_to_parent() {
        let fx = TestFixtures::mainnet_shared();

        // Every paired fixture witness must carry the parent header's post-root pair — the
        // exact values the anchor compares. Near-free: no validation runs; the anchored
        // accept path is exercised by `validate_block_deriving_updates_mainnet_fixtures`.
        let mut anchored = None;
        for (number, hash) in fx.paired_blocks() {
            let block = &fx.blocks[&hash];
            let Some(parent) = fx.blocks.get(&block.consensus_header().parent_hash) else {
                continue;
            };

            let state_root = parent.header.inner.state_root;
            let withdrawals_root =
                parent.header.inner.withdrawals_root.unwrap_or_else(|| {
                    panic!("parent of {number} ({hash}) lacks a withdrawals root")
                });
            assert_eq!(
                B256::from(fx.salt_witnesses[&hash].state_root().unwrap()),
                state_root,
                "witness root for {number} ({hash}) must be the parent's post state root"
            );
            assert_eq!(
                fx.mpt_witness::<MptWitness>(&hash).storage_root,
                withdrawals_root,
                "MPT witness root for {number} ({hash}) must be the parent's post withdrawals root"
            );
            anchored.get_or_insert((hash, state_root, withdrawals_root));
        }
        let Some((hash, state_root, withdrawals_root)) = anchored else {
            panic!("no fixture block has its parent in the set — anchor untested");
        };
        let block = &fx.blocks[&hash];

        // Reject each mismatched half with its own exactly-field-checked error. The witness
        // is tampered (it would fail proof verification), so the anchor error surfacing at
        // all also proves the anchor runs before any proof or replay work — its fail-fast
        // contract.
        let bogus = B256::repeat_byte(0xAB);
        let options = ValidationOptions::anchored(bogus, withdrawals_root);
        let err = run_updates(fx, block, tampered_witness(fx, hash), hash, options).unwrap_err();
        match err {
            ValidationError::PreStateRootMismatch { expected, actual } => {
                assert_eq!(expected, bogus);
                assert_eq!(actual, state_root);
            }
            other => panic!("expected PreStateRootMismatch, got {other:?}"),
        }

        // The matching state half must pass through to the withdrawals check.
        let options = ValidationOptions::anchored(state_root, bogus);
        let err = run_updates(fx, block, tampered_witness(fx, hash), hash, options).unwrap_err();
        match err {
            ValidationError::PreWithdrawalsRootMismatch { expected, actual } => {
                assert_eq!(expected, bogus);
                assert_eq!(actual, withdrawals_root);
            }
            other => panic!("expected PreWithdrawalsRootMismatch, got {other:?}"),
        }
    }

    /// A block carrying only transaction hashes must be rejected as `BlockIncomplete` before
    /// the parent anchor or any witness work.
    #[test]
    fn validate_block_deriving_updates_rejects_hashes_only_block() {
        let fx = TestFixtures::mainnet_shared();
        let (hash, block) = hashes_only_block(fx);

        let witness = fx.salt_witnesses[&hash].clone();
        let err =
            run_updates(fx, &block, witness, hash, ValidationOptions::unanchored()).unwrap_err();
        assert!(matches!(err, ValidationError::BlockIncomplete), "{err:?}");
    }

    /// Corrupting a single witnessed value must fail both entry points with
    /// `WitnessVerificationFailed` — the IPA proof check is unconditional, with no knob to
    /// skip it.
    #[test]
    fn tampered_witness_fails_proof_verification() {
        let fx = TestFixtures::mainnet_shared();
        let (_, hash) = *fx.paired_blocks().first().expect("paired mainnet fixtures");
        let block = &fx.blocks[&hash];

        let tampered = tampered_witness(fx, hash);
        let err =
            run_updates(fx, block, tampered, hash, ValidationOptions::unanchored()).unwrap_err();
        assert!(matches!(err, ValidationError::WitnessVerificationFailed(_)), "{err:?}");

        let err = run_block(fx, block, tampered_witness(fx, hash), hash).unwrap_err();
        assert!(matches!(err, ValidationError::WitnessVerificationFailed(_)), "{err:?}");
    }

    /// Verify-before-consume ordering:
    /// - A tampered witness with `None` metadata must fail with `WitnessVerificationFailed`, never
    ///   `EnvOracleConstructionFailed`, proving `WitnessExternalEnv` runs strictly after
    ///   verification.
    /// - An IPA-valid witness with `capacity = 1` (`< MIN_BUCKET_SIZE`) must pass `Witness::verify`
    ///   yet be rejected by `VerifiedWitness::verify` (`StateReadError`) before reaching
    ///   `WitnessExternalEnv`.
    #[test]
    fn verify_before_consume_rejects_unverified_witness_before_env_oracle() {
        let fx = TestFixtures::mainnet_shared();
        let (_, hash) = *fx.paired_blocks().first().expect("paired mainnet fixtures");
        let block = &fx.blocks[&hash];
        let meta_key =
            *fx.salt_witnesses[&hash].kvs.keys().find(|k| k.is_in_meta_bucket()).unwrap();

        let mut missing_meta = tampered_witness(fx, hash);
        missing_meta.kvs.insert(meta_key, None);
        assert!(matches!(
            run_block(fx, block, missing_meta.clone(), hash),
            Err(ValidationError::WitnessVerificationFailed(_))
        ));
        assert!(matches!(
            run_updates(fx, block, missing_meta, hash, ValidationOptions::unanchored()),
            Err(ValidationError::WitnessVerificationFailed(_))
        ));

        let low_cap = ipa_valid_witness(&[(
            meta_key,
            BucketMeta { nonce: 0, capacity: 1, used: None }.into(),
        )]);
        assert!(Witness::from(low_cap.clone()).verify().is_ok());
        assert!(matches!(
            run_block(fx, block, low_cap.clone(), hash),
            Err(ValidationError::WitnessVerificationFailed(ProofError::StateReadError { .. }))
        ));
        assert!(matches!(
            run_updates(fx, block, low_cap, hash, ValidationOptions::unanchored()),
            Err(ValidationError::WitnessVerificationFailed(ProofError::StateReadError { .. }))
        ));
    }

    /// Injecting an out-of-range metadata slot `(M, (1<<32)|r)`
    /// or level-1 data slot `(B, 256+s)` into a real witness with an intact IPA proof must fail
    /// with `ProofError::InvalidSaltKey`.
    #[test]
    fn rejects_out_of_range_metadata_and_data_slots() {
        let fx = TestFixtures::mainnet_shared();
        let (_, hash) = *fx.paired_blocks().first().expect("paired mainnet fixtures");
        let block = &fx.blocks[&hash];
        let base = &fx.salt_witnesses[&hash];

        // Trace B: metadata slot aliasing `(1u64 << 32) | r`.
        let &meta_key = base.kvs.keys().find(|k| k.is_in_meta_bucket()).unwrap();
        let forged_meta_key =
            SaltKey::from((meta_key.bucket_id(), (1u64 << 32) | meta_key.slot_id()));
        let mut meta_witness = base.clone();
        meta_witness.kvs.insert(
            forged_meta_key,
            Some(BucketMeta { nonce: 0, capacity: 4096, used: None }.into()),
        );
        assert!(matches!(
            VerifiedWitness::verify(meta_witness.clone()),
            Err(ValidationError::WitnessVerificationFailed(ProofError::InvalidSaltKey { key, .. }))
                if key == forged_meta_key
        ));
        assert!(matches!(
            run_block(fx, block, meta_witness.clone(), hash),
            Err(ValidationError::WitnessVerificationFailed(_))
        ));
        assert!(matches!(
            run_updates(fx, block, meta_witness, hash, ValidationOptions::unanchored()),
            Err(ValidationError::WitnessVerificationFailed(_))
        ));

        // Trace A: level-1 data slot `256 + s` aliasing real slot `s`.
        let &data_key = base
            .kvs
            .keys()
            .find(|k| !k.is_in_meta_bucket() && base.proof.levels.get(&k.bucket_id()) == Some(&1))
            .unwrap();
        let forged_data_key = SaltKey::from((data_key.bucket_id(), 256 + data_key.slot_id()));
        let mut data_witness = base.clone();
        data_witness.kvs.insert(forged_data_key, None);
        assert!(matches!(
            VerifiedWitness::verify(data_witness.clone()),
            Err(ValidationError::WitnessVerificationFailed(ProofError::InvalidSaltKey { key, .. }))
                if key == forged_data_key
        ));
        assert!(matches!(
            run_block(fx, block, data_witness, hash),
            Err(ValidationError::WitnessVerificationFailed(_))
        ));
    }

    /// Re-slicing real witnessed entries in place (preserving `blake3(key || value)` so the IPA
    /// proof still verifies!) must be rejected for both cross-bucket and same-bucket re-slices:
    /// - Cross-bucket on mainnet fixtures: storage `(52, 32) -> (20, 64)` and contract `(20, 72) ->
    ///   (52, 40)` are caught by `salt`'s bucket-ownership check
    ///   (`ProofError::InvalidLookupTable`).
    /// - Same-bucket on an honest IPA witness: a precomputed `(ADDR, SLOT)` collision with
    ///   `bucket_id(ADDR) == bucket_id(ADDR || SLOT)` re-sliced `(52, 32) -> (20, 64)` bypasses
    ///   policy-free `salt::Witness::verify()` yet is caught by `VerifiedWitness::verify` via
    ///   `Witness::verify_with(is_valid_plain_kv)`.
    #[test]
    fn rejects_kv_hash_reslicing_on_real_witnesses() {
        let fx = TestFixtures::mainnet_shared();
        for (orig_k, orig_v, split) in [(52usize, 32usize, 20usize), (20, 72, 52)] {
            let hash = fx
                .paired_blocks()
                .into_iter()
                .map(|(_, h)| h)
                .find(|h| {
                    fx.salt_witnesses[h].kvs.iter().any(|(k, v)| {
                        !k.is_in_meta_bucket() &&
                            v.as_ref().is_some_and(|sv| {
                                sv.key().len() == orig_k && sv.value().len() == orig_v
                            })
                    })
                })
                .expect("fixture witness must contain matching entry");
            let mut witness = fx.salt_witnesses[&hash].clone();
            let entry = witness
                .kvs
                .iter_mut()
                .filter(|(k, _)| !k.is_in_meta_bucket())
                .find_map(|(_, v)| {
                    v.as_mut().filter(|sv| sv.key().len() == orig_k && sv.value().len() == orig_v)
                })
                .unwrap();
            let mut combined = Vec::with_capacity(orig_k + orig_v);
            combined.extend_from_slice(entry.key());
            combined.extend_from_slice(entry.value());
            *entry = SaltValue::new(&combined[..split], &combined[split..]);

            // `kv_hash` survived re-slicing, so the raw IPA proof still verifies.
            assert!(witness.verify_proof().is_ok());

            assert!(matches!(
                VerifiedWitness::verify(witness.clone()),
                Err(ValidationError::WitnessVerificationFailed(
                    ProofError::InvalidLookupTable { .. }
                ))
            ));
            assert!(matches!(
                run_block(fx, &fx.blocks[&hash], witness, hash),
                Err(ValidationError::WitnessVerificationFailed(
                    ProofError::InvalidLookupTable { .. }
                ))
            ));
        }

        // Same-bucket re-slicing: precomputed `(ADDR, SLOT)` collision where
        // `hasher::bucket_id(&ADDR) == hasher::bucket_id(&(ADDR || SLOT))`.
        const ADDR: [u8; 20] = [0x11; 20];
        const SLOT: [u8; 32] = [
            0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
            0x02, 0x0b, 0x4f, 0xec,
        ];
        let full_key = PlainKey::Storage(Address::from(ADDR), B256::from(SLOT)).encode();
        let bucket_id = hasher::bucket_id(&full_key);
        assert_eq!(hasher::bucket_id(&ADDR), bucket_id);

        let val32 = PlainValue::Storage(U256::from(0x22u64)).encode();
        let salt_key = SaltKey::from((bucket_id, 0));
        let mut forged = ipa_valid_witness(&[(salt_key, SaltValue::new(&full_key, &val32))]);
        assert!(VerifiedWitness::verify(forged.clone()).is_ok());

        // Re-slice `SaltValue(ADDR || SLOT, val32)` in place into `SaltValue(ADDR, SLOT || val32)`.
        let mut resliced_val = Vec::with_capacity(64);
        resliced_val.extend_from_slice(&SLOT);
        resliced_val.extend_from_slice(&val32);
        forged.kvs.insert(salt_key, Some(SaltValue::new(&ADDR, &resliced_val)));

        // Policy-free `salt::Witness::verify` accepts it (same bucket + valid lookup bijection).
        assert!(Witness::from(forged.clone()).verify().is_ok());
        // `VerifiedWitness::verify` rejects it via `Witness::verify_with(is_valid_plain_kv)`.
        assert!(matches!(
            VerifiedWitness::verify(forged),
            Err(ValidationError::WitnessVerificationFailed(ProofError::StateReadError { reason }))
                if reason.contains("(key_len=20, value_len=64) rejected by policy")
        ));
    }

    /// Non-zero trailing `SaltValue` padding must be rejected during proof query
    /// construction, preventing dirty padding bytes (which `kv_hash` ignores) from passing
    /// `VerifiedWitness::verify` and leaking into `validate_block_deriving_updates`.
    #[test]
    fn rejects_nonzero_salt_value_padding_on_real_witness() {
        let fx = TestFixtures::mainnet_shared();
        let hash = fx
            .paired_blocks()
            .into_iter()
            .map(|(_, h)| h)
            .find(|h| {
                fx.salt_witnesses[h].kvs.iter().any(|(k, v)| {
                    !k.is_in_meta_bucket() &&
                        v.as_ref().is_some_and(|sv| sv.data_len() < salt::MAX_SALT_VALUE_BYTES)
                })
            })
            .expect("fixture witness must contain a padded non-metadata entry");
        let mut witness = fx.salt_witnesses[&hash].clone();
        let entry = witness
            .kvs
            .iter_mut()
            .filter(|(k, _)| !k.is_in_meta_bucket())
            .find_map(|(_, v)| v.as_mut().filter(|sv| sv.data_len() < salt::MAX_SALT_VALUE_BYTES))
            .unwrap();
        entry.data[93] = 0xFF;

        assert!(matches!(
            VerifiedWitness::verify(witness.clone()),
            Err(ValidationError::WitnessVerificationFailed(ProofError::StateReadError { reason }))
                if reason.contains("Malformed SaltValue")
        ));
        assert!(matches!(
            run_updates(fx, &fx.blocks[&hash], witness, hash, ValidationOptions::unanchored()),
            Err(ValidationError::WitnessVerificationFailed(ProofError::StateReadError { .. }))
        ));
    }

    /// Builds a cryptographically valid (IPA-verified) `SaltWitness` over `MemStore`.
    fn ipa_valid_witness(entries: &[(SaltKey, SaltValue)]) -> SaltWitness {
        let store = salt::MemStore::new();
        let updates = StateUpdates {
            data: entries
                .iter()
                .map(|(k, v)| {
                    let old = k.is_in_meta_bucket().then(|| BucketMeta::default().into());
                    (*k, (old, Some(v.clone())))
                })
                .collect(),
        };
        store.update_state(updates.clone());
        let (_, trie_updates) = StateRoot::new(&store).update_fin(&updates).unwrap();
        store.update_trie(trie_updates);
        let keys: Vec<SaltKey> = entries.iter().map(|(k, _)| *k).collect();
        SaltWitness::create(&keys, &store).unwrap()
    }

    /// End-to-end IPA-valid witnesses proving:
    /// 1. Same-bucket `kv_hash` re-slicing `(20, 64)`, `(52, 40)`, `(20, 32)` passes `salt`'s
    ///    `Witness::verify` yet is rejected by `VerifiedWitness::verify`.
    /// 2. Metadata `capacity = 1` (`< MIN_BUCKET_SIZE`) passes `Witness::verify` yet is rejected by
    ///    `VerifiedWitness::verify`.
    /// 3. Wrong-bucket `plain_key` and duplicate `plain_key` pass `SaltProof::check` yet are
    ///    rejected by `VerifiedWitness::verify` with `InvalidLookupTable`.
    #[test]
    fn verified_witness_enforces_evm_and_lookup_invariants() {
        let addr = Address::from([0x11; 20]);
        let acct_key = PlainKey::Account(addr).encode();
        let eoa_val =
            PlainValue::Account(Account { nonce: 1, balance: U256::from(10u64), codehash: None })
                .encode();
        let storage_key = PlainKey::Storage(addr, B256::from([0x22; 32])).encode();
        let storage_val = PlainValue::Storage(U256::from(42u64)).encode();

        let acct_bucket = hasher::bucket_id(&acct_key);
        let storage_bucket = hasher::bucket_id(&storage_key);

        // Baseline valid witness passes `VerifiedWitness::verify`.
        let valid = ipa_valid_witness(&[(
            SaltKey::from((acct_bucket, 0)),
            SaltValue::new(&acct_key, &eoa_val),
        )]);
        assert!(VerifiedWitness::verify(valid).is_ok());

        // 1. Same-bucket invalid `(PlainKey, PlainValue)` layouts: `Witness::verify` passes,
        //    `VerifiedWitness::verify` rejects via `Witness::verify_with(is_valid_plain_kv)`.
        for (bucket, k, v, expected_reason) in [
            (
                acct_bucket,
                acct_key.as_slice(),
                [0xABu8; 64].as_slice(),
                "(key_len=20, value_len=64) rejected by policy",
            ),
            (
                storage_bucket,
                storage_key.as_slice(),
                eoa_val.as_slice(),
                "(key_len=52, value_len=40) rejected by policy",
            ),
            (
                acct_bucket,
                acct_key.as_slice(),
                storage_val.as_slice(),
                "(key_len=20, value_len=32) rejected by policy",
            ),
        ] {
            let w = ipa_valid_witness(&[(SaltKey::from((bucket, 0)), SaltValue::new(k, v))]);
            assert!(Witness::from(w.clone()).verify().is_ok());
            assert!(matches!(
                VerifiedWitness::verify(w),
                Err(ValidationError::WitnessVerificationFailed(ProofError::StateReadError {
                    reason,
                })) if reason.contains(expected_reason)
            ));
        }

        // 2. Metadata capacity below MIN_BUCKET_SIZE: `Witness::verify` passes,
        //    `VerifiedWitness::verify` rejects via `validate_metadata_capacities`.
        let low_cap = ipa_valid_witness(&[(
            bucket_metadata_key(acct_bucket),
            BucketMeta { nonce: 0, capacity: 1, used: None }.into(),
        )]);
        assert!(Witness::from(low_cap.clone()).verify().is_ok());
        assert!(matches!(
            VerifiedWitness::verify(low_cap),
            Err(ValidationError::WitnessVerificationFailed(ProofError::StateReadError { reason }))
                if reason.contains("below MIN_BUCKET_SIZE")
        ));

        // 3. Wrong-bucket plain_key and duplicate plain_key: rejected as `InvalidLookupTable`.
        let other_bucket = if acct_bucket == salt::constant::NUM_META_BUCKETS as u32 {
            acct_bucket + 1
        } else {
            salt::constant::NUM_META_BUCKETS as u32
        };
        let wrong_bucket = ipa_valid_witness(&[(
            SaltKey::from((other_bucket, 0)),
            SaltValue::new(&acct_key, &eoa_val),
        )]);
        assert!(matches!(
            VerifiedWitness::verify(wrong_bucket),
            Err(ValidationError::WitnessVerificationFailed(ProofError::InvalidLookupTable { .. }))
        ));

        let dup_key = ipa_valid_witness(&[
            (SaltKey::from((acct_bucket, 0)), SaltValue::new(&acct_key, &eoa_val)),
            (SaltKey::from((acct_bucket, 1)), SaltValue::new(&acct_key, &eoa_val)),
        ]);
        assert!(matches!(
            VerifiedWitness::verify(dup_key),
            Err(ValidationError::WitnessVerificationFailed(ProofError::InvalidLookupTable { .. }))
        ));
    }

    /// `validate_metadata_capacities` must fail closed if a metadata slot maps to `None` rather
    /// than silently skipping it.
    #[test]
    fn validate_metadata_capacities_rejects_none_entry() {
        let fx = TestFixtures::mainnet_shared();
        let (_, hash) = *fx.paired_blocks().first().expect("paired mainnet fixtures");
        let mut witness = fx.salt_witnesses[&hash].clone();
        let meta_key = *witness.kvs.keys().find(|k| k.is_in_meta_bucket()).unwrap();
        witness.kvs.insert(meta_key, None);

        assert!(matches!(
            validate_metadata_capacities(&witness),
            Err(ProofError::StateReadError { reason }) if reason.contains("missing metadata value")
        ));
    }

    /// `replay_block` surfaces both `ReplayBlockError::Config` and `ReplayBlockError::Execution`
    /// through their respective `ValidationError` variants.
    #[test]
    fn replay_block_maps_config_and_execution_errors() {
        let fx = TestFixtures::mainnet_shared();
        let (_, hash) = *fx.paired_blocks().first().expect("paired mainnet fixtures");
        let block = &fx.blocks[&hash];

        let empty_hardforks = ChainConfig {
            hardforks: mega_hardforks::MegaHardforkConfig::empty(),
            ..chain_config()
        };
        let err = replay_block(
            &empty_hardforks,
            block,
            &revm::database::EmptyDB::default(),
            empty_ext_env().into_external_envs(),
        )
        .unwrap_err();
        assert!(matches!(err, ValidationError::ExecutorConfigInvalid(_)), "{err:?}");

        let err = replay_block(
            &chain_config(),
            block,
            &revm::database::EmptyDB::default(),
            empty_ext_env().into_external_envs(),
        )
        .unwrap_err();
        assert!(matches!(err, ValidationError::BlockReplayFailed(_)), "{err:?}");
    }
}
