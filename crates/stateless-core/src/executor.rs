//! Block execution and stateless validation over SALT witnesses.
use std::{boxed::Box, collections::BTreeMap, fmt::Debug};

use alloy_consensus::{TxReceipt, proofs::calculate_receipt_root, transaction::Recovered};
use alloy_evm::{EvmEnv, block::BlockExecutor};
use alloy_op_evm::block::OpAlloyReceiptBuilder;
use alloy_primitives::{
    Bloom, keccak256,
    map::{AddressMap, B256Map, HashMap},
};
use alloy_rpc_types_eth::{Block, BlockTransactions};
use mega_evm::{
    BlockLimits, ExternalEnvFactory, MegaBlockExecutionCtx, MegaBlockExecutor,
    MegaBlockExecutorFactory, MegaContext, MegaEvm, MegaEvmFactory, MegaHardforks, MegaSpecId,
};
use op_alloy_consensus::OpTxEnvelope;
use op_alloy_rpc_types::Transaction as OpTransaction;
use revm::{
    DatabaseRef,
    context::{BlockEnv, CfgEnv},
    database::{
        State,
        states::{BundleAccount, StateBuilder, bundle_state::BundleRetention},
    },
    primitives::{B256, KECCAK_EMPTY, U256, eip4844::BLOB_BASE_FEE_UPDATE_FRACTION_CANCUN},
    state::Bytecode,
};
use salt::{EphemeralSaltState, SaltValue, SaltWitness, StateRoot, StateUpdates, Witness};
use thiserror::Error;
use tracing::debug;

use crate::{
    chain_spec::ChainSpec,
    data_types::{Account, PlainKey, PlainValue},
    evm_database::{WitnessDatabase, WitnessDatabaseError, WitnessExternalEnv},
    withdrawals::{self, ADDRESS_L2_TO_L1_MESSAGE_PASSER, MptWitness},
};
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
    #[error("Block replay failed during transaction execution: {0}")]
    BlockReplayFailed(#[source] alloy_evm::block::BlockExecutionError),
    #[error("Failed to update salt state: {0}")]
    StateUpdateFailed(#[source] salt::SaltError),
    #[error("Failed to update salt trie: {0}")]
    TrieUpdateFailed(#[source] salt::SaltError),
    #[error("Pre-state root mismatch: expecting {expected:?}, got {actual:?}")]
    PreStateRootMismatch { expected: B256, actual: B256 },
    #[error("Pre-withdrawals root mismatch: expecting {expected:?}, got {actual:?}")]
    PreWithdrawalsRootMismatch { expected: B256, actual: B256 },
    #[error("State root mismatch: claimed {claimed}, got {actual}")]
    StateRootMismatch { actual: B256, claimed: B256 },
    #[error("Receipts root mismatch: claimed {claimed}, got {actual}")]
    ReceiptsRootMismatch { actual: B256, claimed: B256 },
    #[error("Logs bloom mismatch: claimed {claimed}, got {actual}")]
    LogsBloomMismatch { actual: Box<Bloom>, claimed: Box<Bloom> },
    #[error("Gas used mismatch: claimed {claimed}, got {actual}")]
    GasUsedMismatch { actual: u64, claimed: u64 },
}
#[derive(Debug, Clone)]
pub struct BlockExecutionOutput {
    pub receipts_root: B256,
    pub logs_bloom: Bloom,
    pub gas_used: u64,
    pub state_reads: usize,
    pub state_writes: usize,
}
#[derive(Debug, Clone, Default)]
pub struct ValidationStats {
    pub state_reads: usize,
    pub state_writes: usize,
    pub witness_verification_time: f64,
    pub block_replay_time: f64,
    pub salt_update_time: f64,
}
#[derive(Debug, Clone)]
#[non_exhaustive]
pub struct ValidationOptions {
    pub parent_anchor: Option<ParentAnchor>,
}
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ParentAnchor {
    pub state_root: B256,
    pub withdrawals_root: B256,
}
impl ValidationOptions {
    pub fn anchored(state_root: B256, withdrawals_root: B256) -> Self {
        Self { parent_anchor: Some(ParentAnchor { state_root, withdrawals_root }) }
    }
    pub fn unanchored() -> Self {
        Self { parent_anchor: None }
    }
}
pub fn create_evm_env(h: &alloy_consensus::Header, spec: &ChainSpec) -> EvmEnv<MegaSpecId> {
    let cfg = CfgEnv::new_with_spec(spec.spec_id(h.timestamp)).with_chain_id(spec.chain_id);
    let mut env = BlockEnv {
        number: U256::from(h.number),
        beneficiary: h.beneficiary,
        timestamp: U256::from(h.timestamp),
        gas_limit: h.gas_limit,
        basefee: h.base_fee_per_gas.unwrap_or_default(),
        difficulty: h.difficulty,
        prevrandao: Some(h.mix_hash),
        blob_excess_gas_and_price: None,
        slot_num: h.slot_number.unwrap_or_default(),
    };
    if let Some(ex) = h.excess_blob_gas {
        env.set_blob_excess_gas_and_price(ex, BLOB_BASE_FEE_UPDATE_FRACTION_CANCUN);
    }
    EvmEnv::new(cfg, env)
}
pub struct BlockExecutionEnv<ENV> {
    pub evm_env: EvmEnv<MegaSpecId>,
    pub executor_factory:
        MegaBlockExecutorFactory<ChainSpec, MegaEvmFactory<ENV>, OpAlloyReceiptBuilder>,
    pub ctx: MegaBlockExecutionCtx,
}
pub type EnvExecutor<'a, DB, I, ENV> = MegaBlockExecutor<
    ChainSpec,
    MegaEvm<&'a mut State<DB>, I, <ENV as ExternalEnvFactory>::EnvTypes>,
    OpAlloyReceiptBuilder,
>;
impl<ENV: ExternalEnvFactory + Clone> BlockExecutionEnv<ENV> {
    pub fn start_executor_with_inspector<'a, DB, I>(
        &self,
        state: &'a mut State<DB>,
        inspector: I,
    ) -> Result<EnvExecutor<'a, DB, I, ENV>, ValidationError>
    where
        DB: alloy_evm::Database + 'a,
        I: revm::Inspector<MegaContext<&'a mut State<DB>, ENV::EnvTypes>> + 'a,
    {
        let mut exec = self.executor_factory.create_executor_with_inspector(
            state,
            self.ctx.clone(),
            self.evm_env.clone(),
            inspector,
        );
        exec.apply_pre_execution_changes().map_err(ValidationError::BlockReplayFailed)?;
        Ok(exec)
    }
}
pub fn create_block_execution_env<ENV: ExternalEnvFactory + Clone>(
    spec: &ChainSpec,
    h: &alloy_consensus::Header,
    ext: ENV,
) -> BlockExecutionEnv<ENV> {
    let limits = match spec.hardfork(h.timestamp) {
        Some(hf) => BlockLimits::from_hardfork_and_block_gas_limit(hf, h.gas_limit),
        None => BlockLimits::no_limits().with_block_gas_limit(h.gas_limit),
    };
    BlockExecutionEnv {
        evm_env: create_evm_env(h, spec),
        executor_factory: MegaBlockExecutorFactory::new(
            spec.clone(),
            MegaEvmFactory::new().with_external_env_factory(ext),
            OpAlloyReceiptBuilder::default(),
        ),
        ctx: MegaBlockExecutionCtx::new(
            h.parent_hash,
            h.parent_beacon_block_root,
            h.extra_data.clone(),
            limits,
        ),
    }
}
pub trait BlockInput {
    fn consensus_header(&self) -> &alloy_consensus::Header;
    fn block_hash(&self) -> B256;
    fn is_complete(&self) -> bool;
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
        let full = match &self.transactions {
            BlockTransactions::Full(txs) => txs.as_slice(),
            _ => &[],
        };
        full.iter().map(|tx| tx.inner.inner.as_recovered_ref())
    }
}
#[cfg(feature = "std")]
static ACTIVE_VALIDATIONS: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);
#[cfg(feature = "std")]
struct ActiveGuard;
#[cfg(feature = "std")]
impl ActiveGuard {
    #[inline]
    fn enter() -> (Self, usize) {
        (Self, ACTIVE_VALIDATIONS.fetch_add(1, std::sync::atomic::Ordering::Relaxed) + 1)
    }
}
#[cfg(feature = "std")]
impl Drop for ActiveGuard {
    #[inline]
    fn drop(&mut self) {
        ACTIVE_VALIDATIONS.fetch_sub(1, std::sync::atomic::Ordering::Relaxed);
    }
}
pub fn replay_block<B, DB, ENV, E>(
    spec: &ChainSpec,
    block: &B,
    db: &DB,
    oracle: ENV,
) -> Result<(AddressMap<BundleAccount>, BlockExecutionOutput), ValidationError>
where
    B: BlockInput,
    DB: DatabaseRef<Error = E> + Debug,
    ENV: ExternalEnvFactory + Clone,
    E: core::error::Error + Send + Sync + 'static,
{
    if !block.is_complete() {
        return Err(ValidationError::BlockIncomplete);
    }
    let h = block.consensus_header();
    let mut state = StateBuilder::new().with_database_ref(db).with_bundle_update().build();
    debug!(block_number = h.number, block_hash = ?block.block_hash(), hardfork = ?spec.hardfork(h.timestamp), "Replay block");
    let BlockExecutionEnv { evm_env, executor_factory, ctx } =
        create_block_execution_env(spec, h, oracle);
    let mut exec = executor_factory.create_executor(&mut state, ctx, evm_env);
    exec.apply_pre_execution_changes().map_err(ValidationError::BlockReplayFailed)?;
    for tx in block.txs_recovered() {
        exec.execute_transaction(tx).map_err(ValidationError::BlockReplayFailed)?;
    }
    let res = exec.apply_post_execution_changes().map_err(ValidationError::BlockReplayFailed)?;
    let (gas_used, receipts) = (res.gas_used, &res.receipts);
    let calc_rec = || {
        (receipts.iter().fold(Bloom::ZERO, |a, r| a | r.bloom()), calculate_receipt_root(receipts))
    };
    let finish_st = || {
        state.merge_transitions(BundleRetention::PlainState);
        let acc: usize = state
            .cache
            .accounts
            .values()
            .map(|a| 1 + a.account.as_ref().map_or(0, |a| a.storage.len()))
            .sum();
        let wr: usize = state
            .bundle_state
            .state
            .values()
            .map(|a| {
                (a.info != a.original_info) as usize +
                    a.storage.values().filter(|s| s.is_changed()).count()
            })
            .sum();
        (state.bundle_state.state, acc.saturating_sub(wr), wr)
    };
    #[cfg(feature = "std")]
    let ((logs_bloom, receipts_root), (accounts, state_reads, state_writes)) = if receipts.len() >=
        128 &&
        ACTIVE_VALIDATIONS.load(std::sync::atomic::Ordering::Relaxed) <= 2
    {
        let mut rec = None;
        let st = rayon::in_place_scope(|s| {
            s.spawn(|_| rec = Some(calc_rec()));
            finish_st()
        });
        (rec.expect("receipts task ran"), st)
    } else {
        (calc_rec(), finish_st())
    };
    #[cfg(not(feature = "std"))]
    let ((logs_bloom, receipts_root), (accounts, state_reads, state_writes)) =
        (calc_rec(), finish_st());
    Ok((
        accounts,
        BlockExecutionOutput { receipts_root, logs_bloom, gas_used, state_reads, state_writes },
    ))
}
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
fn derive_state_updates(
    w: &Witness,
    accounts: AddressMap<BundleAccount>,
) -> Result<StateUpdates, ValidationError> {
    let (mut ws, mut ups, mut slow, mut buf) =
        (EphemeralSaltState::new(w), StateUpdates::default(), BTreeMap::new(), [0u8; 72]);
    let mut apply = |key: &[u8], val: Option<&[u8]>| {
        if let (Ok(Some((sk, old))), Some(new)) = (ws.find(key), val) {
            ws.update_value(&mut ups, sk, Some(old), Some(SaltValue::new(key, new)));
        } else {
            slow.insert(key.to_vec(), val.map(<[u8]>::to_vec));
        }
    };
    for (addr, acct) in accounts {
        if acct.info != acct.original_info {
            let acc = acct.info.map(|i| Account {
                nonce: i.nonce,
                balance: i.balance,
                codehash: (i.code_hash != KECCAK_EMPTY).then_some(i.code_hash),
            });
            let val = acc
                .as_ref()
                .filter(|a| !a.is_empty())
                .map(|a| PlainValue::encode_account_into(a, &mut buf));
            apply(PlainKey::account_key_bytes(&addr), val);
        }
        for (slot, v) in acct.storage {
            if v.previous_or_original_value != v.present_value {
                let (kb, vb) = (
                    PlainKey::storage_key_bytes(addr, B256::new(slot.to_be_bytes())),
                    v.present_value.to_be_bytes::<32>(),
                );
                apply(kb.as_slice(), (!v.present_value.is_zero()).then_some(vb.as_slice()));
            }
        }
    }
    if !slow.is_empty() {
        ups.merge(ws.update_fin(&slow).map_err(ValidationError::StateUpdateFailed)?);
    }
    Ok(ups)
}
fn verify_replay_outputs(
    h: &alloy_consensus::Header,
    o: &BlockExecutionOutput,
    withdrawals: B256Map<U256>,
    mpt: &MptWitness,
) -> Result<(), ValidationError> {
    mpt.verify(h, withdrawals).map_err(ValidationError::WithdrawalValidationFailed)?;
    if o.receipts_root != h.receipts_root {
        return Err(ValidationError::ReceiptsRootMismatch {
            actual: o.receipts_root,
            claimed: h.receipts_root,
        });
    }
    if o.logs_bloom != h.logs_bloom {
        return Err(ValidationError::LogsBloomMismatch {
            actual: Box::new(o.logs_bloom),
            claimed: Box::new(h.logs_bloom),
        });
    }
    if o.gas_used != h.gas_used {
        return Err(ValidationError::GasUsedMismatch { actual: o.gas_used, claimed: h.gas_used });
    }
    Ok(())
}
fn timed<T, E>(f: impl FnOnce() -> Result<T, E>) -> Result<(T, f64), E> {
    #[cfg(feature = "std")]
    let t = std::time::Instant::now();
    let res = f()?;
    #[cfg(feature = "std")]
    let dt = t.elapsed().as_secs_f64();
    #[cfg(not(feature = "std"))]
    let dt = 0.0_f64;
    Ok((res, dt))
}
fn verify_and_replay<B: BlockInput>(
    spec: &ChainSpec,
    block: &B,
    sw: SaltWitness,
    contracts: &HashMap<B256, Bytecode>,
) -> Result<
    (Witness, AddressMap<BundleAccount>, BlockExecutionOutput, ValidationStats),
    ValidationError,
> {
    let header = block.consensus_header();
    let ext = WitnessExternalEnv::new(&sw, header.number)
        .map_err(ValidationError::EnvOracleConstructionFailed)?;
    let witness = Witness::from(sw);
    let db = WitnessDatabase { header, witness: &witness, contracts };
    let do_v = || timed(|| witness.verify().map_err(ValidationError::WitnessVerificationFailed));
    let do_r = || timed(|| replay_block(spec, block, &db, ext));
    #[cfg(feature = "std")]
    let (v_res, r_res) = {
        let (_g, active) = ActiveGuard::enter();
        if active <= 2 {
            let mut vr = None;
            let rr = rayon::in_place_scope(|s| {
                s.spawn(|_| vr = Some(do_v()));
                do_r()
            });
            (vr.expect("verify task ran"), rr)
        } else {
            (do_v(), do_r())
        }
    };
    #[cfg(not(feature = "std"))]
    let (v_res, r_res) = (do_v(), do_r());
    let (((), vt), ((accounts, out), rt)) = (v_res?, r_res?);
    let stats = ValidationStats {
        state_reads: out.state_reads,
        state_writes: out.state_writes,
        witness_verification_time: vt,
        block_replay_time: rt,
        salt_update_time: 0.0,
    };
    Ok((witness, accounts, out, stats))
}
pub fn validate_block<B: BlockInput>(
    spec: &ChainSpec,
    block: &B,
    sw: SaltWitness,
    mpt: MptWitness,
    contracts: &HashMap<B256, Bytecode>,
) -> Result<ValidationStats, ValidationError> {
    if !block.is_complete() {
        return Err(ValidationError::BlockIncomplete);
    }
    let h = block.consensus_header();
    let (w, accounts, out, mut stats) = verify_and_replay(spec, block, sw, contracts)?;
    let ws = withdrawal_storage(&accounts);
    let (root, st) = timed(|| {
        let ups = derive_state_updates(&w, accounts)?;
        Ok::<_, ValidationError>(
            StateRoot::new(&w).update_fin(&ups).map_err(ValidationError::TrieUpdateFailed)?.0,
        )
    })?;
    stats.salt_update_time = st;
    verify_replay_outputs(h, &out, ws, &mpt)?;
    let actual = B256::from(root);
    if actual != h.state_root {
        return Err(ValidationError::StateRootMismatch { actual, claimed: h.state_root });
    }
    Ok(stats)
}
pub fn validate_block_deriving_updates<B: BlockInput>(
    spec: &ChainSpec,
    block: &B,
    sw: SaltWitness,
    mpt: MptWitness,
    contracts: &HashMap<B256, Bytecode>,
    opts: ValidationOptions,
) -> Result<(StateUpdates, ValidationStats), ValidationError> {
    if !block.is_complete() {
        return Err(ValidationError::BlockIncomplete);
    }
    let h = block.consensus_header();
    if let Some(a) = opts.parent_anchor {
        let actual =
            B256::from(sw.state_root().map_err(ValidationError::WitnessVerificationFailed)?);
        if actual != a.state_root {
            return Err(ValidationError::PreStateRootMismatch { expected: a.state_root, actual });
        }
        if mpt.storage_root != a.withdrawals_root {
            return Err(ValidationError::PreWithdrawalsRootMismatch {
                expected: a.withdrawals_root,
                actual: mpt.storage_root,
            });
        }
    }
    let (w, accounts, out, mut stats) = verify_and_replay(spec, block, sw, contracts)?;
    verify_replay_outputs(h, &out, withdrawal_storage(&accounts), &mpt)?;
    let (ups, st) = timed(|| derive_state_updates(&w, accounts))?;
    stats.salt_update_time = st;
    Ok((ups, stats))
}

#[cfg(test)]
mod tests {
    use salt::METADATA_KEYS_RANGE;
    use stateless_test_utils::{fixtures::TestFixtures, logging::init_test_logging};

    use super::*;
    fn chain_spec() -> ChainSpec {
        ChainSpec::from_genesis(TestFixtures::mainnet_shared().load_genesis().unwrap())
    }
    fn empty_ext(n: u64) -> WitnessExternalEnv {
        WitnessExternalEnv::from_light_witness(&crate::LightWitness::default(), n).unwrap()
    }
    fn tampered(fx: &TestFixtures, hash: B256) -> SaltWitness {
        let mut sw = fx.salt_witnesses[&hash].clone();
        let v = sw
            .kvs
            .iter_mut()
            .filter(|(k, _)| !METADATA_KEYS_RANGE.contains(k))
            .find_map(|(_, v)| v.as_mut().filter(|v| !v.value().is_empty()))
            .unwrap();
        let (k, mut bytes) = (v.key().to_vec(), v.value().to_vec());
        bytes[0] ^= 1;
        *v = SaltValue::new(&k, &bytes);
        sw
    }
    #[test]
    fn execution_env_limits_and_inspector_prologue() {
        let hdr = alloy_consensus::Header { gas_limit: 12_345, ..Default::default() };
        assert_eq!(
            create_block_execution_env(&ChainSpec::default(), &hdr, empty_ext(0)).ctx.block_limits,
            BlockLimits::no_limits().with_block_gas_limit(12_345)
        );
        let spec = chain_spec();
        let hdr = alloy_consensus::Header {
            timestamp: u64::MAX,
            gas_limit: 30_000_000,
            parent_beacon_block_root: Some(B256::ZERO),
            ..Default::default()
        };
        let env = create_block_execution_env(&spec, &hdr, empty_ext(0));
        assert_eq!(
            env.ctx.block_limits,
            BlockLimits::from_hardfork_and_block_gas_limit(
                spec.hardfork(hdr.timestamp).unwrap(),
                hdr.gas_limit
            )
        );
        let mut st = StateBuilder::new()
            .with_database_ref(revm::database::EmptyDB::default())
            .with_bundle_update()
            .build();
        env.start_executor_with_inspector(&mut st, revm::inspector::NoOpInspector).unwrap();
    }
    #[test]
    fn block_input_and_incomplete_rejection() {
        let fx = TestFixtures::mainnet_shared();
        let (num, h) = fx.paired_blocks()[0];
        let blk = &fx.blocks[&h];
        assert!(
            blk.is_complete() &&
                BlockInput::block_hash(blk) == h &&
                blk.consensus_header().number == num
        );
        let BlockTransactions::Full(txs) = &blk.transactions else { panic!() };
        assert_eq!(blk.txs_recovered().count(), txs.len());
        for (r, tx) in blk.txs_recovered().zip(txs) {
            assert_eq!(r.signer(), tx.inner.inner.signer());
        }
        let mut inc = blk.clone();
        inc.transactions = BlockTransactions::Hashes(Default::default());
        assert!(!inc.is_complete() && inc.txs_recovered().count() == 0);
        let (spec, sw, mpt) =
            (chain_spec(), fx.salt_witnesses[&h].clone(), fx.mpt_witness::<MptWitness>(&h));
        let un = ValidationOptions::unanchored();
        assert!(matches!(
            validate_block(&spec, &inc, sw.clone(), mpt.clone(), &fx.contracts),
            Err(ValidationError::BlockIncomplete)
        ));
        assert!(matches!(
            validate_block_deriving_updates(&spec, &inc, sw, mpt, &fx.contracts, un),
            Err(ValidationError::BlockIncomplete)
        ));
    }
    #[test]
    fn validate_mainnet_fixtures_both_entry_points() {
        let _log = init_test_logging("stateless_core");
        let (fx, spec) = (TestFixtures::mainnet_shared(), chain_spec());
        let paired = fx.paired_blocks();
        assert!(!paired.is_empty());
        let mut anchored = None;
        for &(num, h) in &paired {
            let (blk, mpt) = (&fx.blocks[&h], fx.mpt_witness::<MptWitness>(&h));
            let sw = &fx.salt_witnesses[&h];
            validate_block(&spec, blk, sw.clone(), mpt.clone(), &fx.contracts)
                .unwrap_or_else(|e| panic!("validate_block {num}: {e:?}"));
            let opts = match fx.blocks.get(&blk.consensus_header().parent_hash) {
                Some(p) => {
                    let (sr, wr) =
                        (p.header.inner.state_root, p.header.inner.withdrawals_root.unwrap());
                    assert_eq!((B256::from(sw.state_root().unwrap()), mpt.storage_root), (sr, wr));
                    anchored.get_or_insert((h, sr, wr));
                    ValidationOptions::anchored(sr, wr)
                }
                None => ValidationOptions::unanchored(),
            };
            let (ups, st) =
                validate_block_deriving_updates(&spec, blk, sw.clone(), mpt, &fx.contracts, opts)
                    .unwrap_or_else(|e| panic!("deriving_updates {num}: {e:?}"));
            assert!(st.witness_verification_time > 0.0 || cfg!(not(feature = "std")));
            assert_eq!(
                B256::from(StateRoot::new(sw).update_fin(&ups).unwrap().0),
                blk.consensus_header().state_root
            );
        }
        let (h, sr, wr) = anchored.expect("anchored fixture");
        let (blk, mpt, bogus) =
            (&fx.blocks[&h], fx.mpt_witness::<MptWitness>(&h), B256::repeat_byte(0xAB));
        let der = |opts| {
            validate_block_deriving_updates(
                &spec,
                blk,
                tampered(fx, h),
                mpt.clone(),
                &fx.contracts,
                opts,
            )
        };
        assert!(
            matches!(der(ValidationOptions::anchored(bogus, wr)), Err(ValidationError::PreStateRootMismatch { expected, actual }) if expected == bogus && actual == sr)
        );
        assert!(
            matches!(der(ValidationOptions::anchored(sr, bogus)), Err(ValidationError::PreWithdrawalsRootMismatch { expected, actual }) if expected == bogus && actual == wr)
        );
        assert!(matches!(
            der(ValidationOptions::unanchored()),
            Err(ValidationError::WitnessVerificationFailed(_))
        ));
        assert!(matches!(
            validate_block(&spec, blk, tampered(fx, h), mpt, &fx.contracts),
            Err(ValidationError::WitnessVerificationFailed(_))
        ));
    }
}
