//! Tracing Executor for Debug and Trace RPC Methods
//!
//! This module provides tracing capabilities for block and transaction execution,
//! enabling the `debug_*` and `trace_*` RPC methods in the debug-trace-server.
//!
//! # Architecture
//! The tracing executor uses a witness-backed database to replay transactions
//! without requiring access to the full state database. Every tracer runs inside a
//! [`GuardInspector`] enforcing per-transaction call-frame and log bounds plus per-request
//! struct-log byte, deadline, and cancellation bounds, and RPC handlers dispatch tracing onto
//! [`TracePool`] so synchronous EVM execution stays off the async runtime.
//!
//! # Supported Tracer Types
//! ## Geth-style (debug_* methods)
//! - `CallTracer` - Nested call frame traces
//! - `PreStateTracer` - Pre/post state diff
//! - `FourByteTracer` - Function selector statistics
//! - `NoopTracer` - No-op for testing
//! - `MuxTracer` - Multiple tracers combined
//! - `FlatCallTracer` - Flat call traces
//! - Default struct logger - Detailed opcode-level traces
//!
//! ## Parity-style (trace_* methods)
//! - `LocalizedTransactionTrace` - Flat call traces with block/tx context

mod guard;
mod pool;
#[cfg(test)]
pub(crate) mod tests;

use alloy_consensus::Transaction;
use alloy_evm::{Evm as _, block::BlockExecutor};
use alloy_primitives::{B256, map::HashMap};
use alloy_rpc_types_eth::{Block, BlockTransactions, TransactionInfo};
use alloy_rpc_types_trace::{
    geth::{
        FourByteFrame, GethDebugBuiltInTracerType, GethDebugTracerConfig, GethDebugTracerType,
        GethDebugTracingOptions, GethDefaultTracingOptions, GethTrace, NoopFrame, TraceResult,
        call::{CallConfig, FlatCallConfig},
        pre_state::{AccountState, PreStateConfig, PreStateFrame},
    },
    parity::LocalizedTransactionTrace,
};
use eyre::Result;
use op_alloy_network::TransactionResponse;
use op_alloy_rpc_types::Transaction as OpTransaction;
use revm::{
    DatabaseCommit, DatabaseRef,
    database::{CacheDB, State},
    state::{Bytecode, EvmState},
};
use revm_inspectors::tracing::{
    FourByteInspector, MuxInspector, TracingInspector, TracingInspectorConfig,
};
use stateless_core::{
    chain_spec::ChainSpec,
    evm_database::{WitnessDatabase, WitnessExternalEnv},
    executor::{BlockExecutionEnv, EnvExecutor, ValidationError, create_block_execution_env},
    light_witness::{LightWitness, LightWitnessExecutor},
};
use tracing::{instrument, trace, warn};

use self::guard::GuardInspector;
pub use self::{
    guard::{
        DEFAULT_TRACE_MAX_CALL_FRAMES, DEFAULT_TRACE_MAX_LOGS, DEFAULT_TRACE_MAX_STRUCT_LOG_BYTES,
        DEFAULT_TRACE_TIMEOUT_SECS, MAX_TRACE_TIMEOUT_SECS, TraceAbort, TraceExecutionContext,
        TraceLimits, parse_trace_timeout, safe_deadline,
    },
    pool::{MAX_TRACE_CONCURRENT, TracePool, default_trace_max_concurrent},
};

/// Returns distinct contract code hashes referenced by the witness, sorted for stable ordering.
pub fn extract_code_hashes(witness: &LightWitness) -> Vec<B256> {
    stateless_core::collect_code_hashes(&witness.kvs)
}

/// Represents a tracer variant that uses `TracingInspector` under the hood.
///
/// Unifies CallTracer, PreStateTracer, FlatCallTracer, and the default struct logger
/// to reduce code duplication in `trace_block` and `trace_transaction`.
enum TracerKind {
    Call(CallConfig),
    PreState(PreStateConfig),
    FlatCall(FlatCallConfig),
    Default(GethDebugTracingOptions),
}

impl TracerKind {
    fn inspector_config(&self) -> TracingInspectorConfig {
        match self {
            Self::Call(cfg) => TracingInspectorConfig::from_geth_call_config(cfg),
            Self::PreState(cfg) => TracingInspectorConfig::from_geth_prestate_config(cfg),
            Self::FlatCall(cfg) => TracingInspectorConfig::from_flat_call_config(cfg),
            Self::Default(opts) => TracingInspectorConfig::from_geth_config(&opts.config),
        }
    }

    fn create_inspector(&self) -> TracingInspector {
        TracingInspector::new(self.inspector_config())
    }

    fn struct_log_options(&self) -> Option<&GethDefaultTracingOptions> {
        match self {
            Self::Default(opts) => Some(&opts.config),
            _ => None,
        }
    }
}

/// Pre-built execution environment for fast tracing operations.
struct TracingEnv<'a> {
    transactions: &'a [OpTransaction],
    /// Shared with `replay_block`: the same env, factory, hardfork → limits mapping, and
    /// extra_data (system transactions) the validator executes with.
    exec: BlockExecutionEnv<WitnessExternalEnv>,
    /// Witness DB built from the consensus header of the block this env was built from —
    /// the single projection point, so it can never be paired with a different block's header.
    db: WitnessDatabase<'a, LightWitnessExecutor>,
}

impl<'a> TracingEnv<'a> {
    fn new(
        chain_spec: &ChainSpec,
        block: &'a Block<OpTransaction>,
        witness: &'a LightWitnessExecutor,
        contracts: &'a HashMap<B256, Bytecode>,
    ) -> Result<Self, ValidationError> {
        let BlockTransactions::Full(transactions) = &block.transactions else {
            return Err(ValidationError::BlockIncomplete);
        };

        let ext_env = WitnessExternalEnv::from_light_witness_executor(witness, block.header.number)
            .map_err(ValidationError::EnvOracleConstructionFailed)?;

        let exec = create_block_execution_env(chain_spec, &block.header.inner, ext_env);

        let db = WitnessDatabase { header: &block.header.inner, witness, contracts };

        Ok(Self { transactions, exec, db })
    }
}

fn tx_info_at(block: &Block<OpTransaction>, tx: &OpTransaction, index: usize) -> TransactionInfo {
    TransactionInfo {
        hash: Some(tx.inner.tx_hash()),
        index: Some(index as u64),
        block_hash: Some(block.header.hash),
        block_number: Some(block.header.number),
        base_fee: block.header.base_fee_per_gas,
        block_timestamp: Some(block.header.timestamp),
    }
}

/// Why a trace failed — the discriminant the RPC layer keys cache hygiene off.
///
/// [`Self::Data`] and [`Self::Panic`] may evict the block's entry from the block-data cache:
/// the block's witness/env failed to replay or tripped an unexpected panic, so the cached data
/// cannot be assumed healthy. [`Self::Request`] and [`Self::Aborted`] say nothing about the
/// block's data and never evict.
#[derive(Debug, thiserror::Error)]
pub enum TraceError {
    /// The request is at fault; the block data is fine.
    #[error("{0}")]
    Request(String),
    /// The trace was halted early because a resource limit, timeout, or cancellation fired.
    #[error(transparent)]
    Aborted(#[from] TraceAbort),
    /// The block's data failed to replay (bad or incomplete witness, env mismatch).
    #[error(transparent)]
    Data(#[from] ValidationError),
    /// The blocking trace worker panicked or exited unexpectedly.
    #[error("trace worker panicked: {0}")]
    Panic(String),
}

/// Request-attributable error: tracer config parsing, inspector construction, or tracer
/// output — nothing about the block's data.
fn request_error(context: &str, e: impl std::fmt::Debug) -> TraceError {
    TraceError::Request(format!("{context}: {e:?}"))
}

/// Data-attributable error for a trace frame that failed to build.
fn frame_build_error(context: &str, e: impl std::fmt::Debug) -> ValidationError {
    ValidationError::BlockReplayFailed(alloy_evm::block::BlockExecutionError::msg(format!(
        "{context}: {e:?}"
    )))
}

/// Logs and types a per-transaction replay failure.
fn tx_replay_failure(
    index: usize,
    tx_hash: B256,
    e: alloy_evm::block::BlockExecutionError,
) -> ValidationError {
    warn!(tx_index = index, tx_hash = %tx_hash, %e, "Transaction trace failed");
    ValidationError::BlockReplayFailed(e)
}

/// Parses the mux `tracerConfig` and builds its inspector.
fn mux_inspector(tracer_config: &GethDebugTracerConfig) -> Result<MuxInspector, TraceError> {
    let config = tracer_config
        .clone()
        .into_mux_config()
        .map_err(|e| request_error("invalid muxTracer tracerConfig", e))?;
    MuxInspector::try_from_config(config)
        .map_err(|e| request_error("invalid muxTracer tracerConfig", e))
}

/// Parses a config-reading builtin's `tracerConfig` into its [`TracerKind`].
fn builtin_tracer_kind(
    builtin: GethDebugBuiltInTracerType,
    tracer_config: &GethDebugTracerConfig,
) -> Result<TracerKind, TraceError> {
    let config = tracer_config.clone();
    match builtin {
        GethDebugBuiltInTracerType::CallTracer => config
            .into_call_config()
            .map(TracerKind::Call)
            .map_err(|e| request_error("invalid callTracer tracerConfig", e)),
        GethDebugBuiltInTracerType::PreStateTracer => config
            .into_pre_state_config()
            .map(TracerKind::PreState)
            .map_err(|e| request_error("invalid prestateTracer tracerConfig", e)),
        GethDebugBuiltInTracerType::FlatCallTracer => config
            .into_flat_call_config()
            .map(TracerKind::FlatCall)
            .map_err(|e| request_error("invalid flatCallTracer tracerConfig", e)),
        GethDebugBuiltInTracerType::Erc7562Tracer => {
            Err(request_error("Unsupported tracer", "erc7562Tracer"))
        }
        GethDebugBuiltInTracerType::FourByteTracer |
        GethDebugBuiltInTracerType::NoopTracer |
        GethDebugBuiltInTracerType::MuxTracer => {
            Err(request_error("tracer takes no typed tracerConfig here", builtin))
        }
    }
}

type TraceState<'a> = State<
    revm::database::WrapDatabaseRef<&'a CacheDB<&'a WitnessDatabase<'a, LightWitnessExecutor>>>,
>;

/// Replays the transactions preceding `tx_index` through `executor` while keeping the guard's
/// deadline and cancellation checks active (output caps stay paused until `activate`).
fn replay_preceding_txs<'a, DB, I>(
    executor: &mut EnvExecutor<'a, DB, GuardInspector<I>, WitnessExternalEnv>,
    env: &TracingEnv<'_>,
    tx_index: usize,
) -> Result<(), TraceError>
where
    DB: alloy_evm::Database + 'a,
    I: revm::Inspector<
            mega_evm::MegaContext<
                &'a mut State<DB>,
                <WitnessExternalEnv as mega_evm::ExternalEnvFactory>::EnvTypes,
            >,
        > + 'a,
{
    for tx in env.transactions.iter().take(tx_index) {
        executor.inspector_mut().check_before_tx()?;
        let res = executor.execute_transaction(&tx.inner.inner);
        if let Some(abort) = executor.inspector().abort_reason() {
            return Err(TraceError::Aborted(abort.clone()));
        }
        res.map_err(ValidationError::BlockReplayFailed)?;
    }
    Ok(())
}

/// Runs one transaction under a [`GuardInspector`], surfacing any recorded [`TraceAbort`]
/// ahead of `BlockReplayFailed` so a bounded halt never misclassifies healthy block data.
macro_rules! run_guarded_tx {
    ($executor:ident, $tx:expr, $index:expr, $tx_hash:expr) => {{
        $executor.inspector_mut().check_before_tx()?;
        let run_res = $executor.run_transaction($tx);
        if let Some(abort) = $executor.inspector().abort_reason() {
            return Err(TraceError::Aborted(abort.clone()));
        }
        match run_res {
            Ok(outcome) => outcome,
            Err(e) => return Err(tx_replay_failure($index, $tx_hash, e).into()),
        }
    }};
}

/// Extracts the traced transaction's frame from the executor's guarded `TracingInspector`.
macro_rules! extract_trace_frame {
    ($executor:ident, $tracer:expr, $result_and_state:expr, $tx_gas_limit:expr, $info:expr) => {{
        $executor.inspector_mut().check_before_tx()?;
        let result_and_state = &$result_and_state;
        match $tracer {
            TracerKind::Call(call_config) => {
                let gas_used = result_and_state.result.tx_gas_used();
                let inspector = $executor.inspector_mut().inner_mut();
                inspector.set_transaction_gas_limit($tx_gas_limit);
                Ok(GethTrace::from(
                    inspector.geth_builder().geth_call_traces(*call_config, gas_used),
                ))
            }
            TracerKind::PreState(prestate_config) => {
                $executor.inspector_mut().inner_mut().set_transaction_gas_limit($tx_gas_limit);
                let frame_result = {
                    let db = $executor.evm.db();
                    let inspector = $executor.inspector().inner();
                    inspector.geth_builder().geth_prestate_traces(
                        result_and_state,
                        prestate_config,
                        db,
                    )
                };
                match frame_result {
                    Ok(frame) => {
                        let final_frame = if prestate_config.is_diff_mode() {
                            let db = $executor.evm.db();
                            add_accessed_unchanged_accounts(frame, &result_and_state.state, db)
                        } else {
                            frame
                        };
                        Ok(GethTrace::from(final_frame))
                    }
                    Err(e) => Err(frame_build_error("PreState trace failed", e)),
                }
            }
            TracerKind::FlatCall(_) => {
                // Take the inner inspector via `replace_inner` so per-tx counters and storage
                // tracking reset while request-level deadline, cancellation, and struct-log
                // byte budgets carry across block transactions.
                let frame: alloy_rpc_types_trace::geth::call::FlatCallFrame = $executor
                    .inspector_mut()
                    .replace_inner($tracer.create_inspector())
                    .with_transaction_gas_limit($tx_gas_limit)
                    .into_parity_builder()
                    .into_localized_transaction_traces($info);
                Ok(GethTrace::from(frame))
            }
            TracerKind::Default(opts) => {
                let gas_used = result_and_state.result.tx_gas_used();
                let return_value = result_and_state.result.output().cloned().unwrap_or_default();
                let inspector = $executor.inspector_mut().inner_mut();
                inspector.set_transaction_gas_limit($tx_gas_limit);
                Ok(GethTrace::from(inspector.geth_builder().geth_traces(
                    gas_used,
                    return_value,
                    opts.config,
                )))
            }
        }
    }};
}

/// Traces all transactions in a block using a guarded `TracingInspector`-based tracer.
fn trace_block_with_tracing_inspector(
    env: &TracingEnv<'_>,
    block: &Block<OpTransaction>,
    state: &mut TraceState<'_>,
    tracer: &TracerKind,
    ctx: TraceExecutionContext,
) -> Result<Vec<TraceResult>, TraceError> {
    let guard = GuardInspector::new(tracer.create_inspector(), ctx, tracer.struct_log_options());
    let mut executor = env.exec.start_executor_with_inspector(state, guard)?;

    let mut results = Vec::with_capacity(env.transactions.len());
    for (index, tx) in env.transactions.iter().enumerate() {
        let tx_hash = tx.inner.tx_hash();
        let recovered_tx = &tx.inner.inner;
        trace!(tx_index = index, tx_hash = %tx_hash, "Tracing transaction");

        let outcome = run_guarded_tx!(executor, recovered_tx, index, tx_hash);
        let result_and_state = outcome.inner.result_and_state;
        let trace_result = extract_trace_frame!(
            executor,
            tracer,
            result_and_state,
            tx.inner.gas_limit(),
            tx_info_at(block, tx, index)
        )?;

        results.push(TraceResult::Success { result: trace_result, tx_hash: Some(tx_hash) });

        // FlatCall already swapped in a fresh inner inspector via `replace_inner`.
        if !matches!(tracer, TracerKind::FlatCall(_)) {
            let _ = executor.inspector_mut().replace_inner(tracer.create_inspector());
        }
        executor.evm.db_mut().commit(result_and_state.state);
    }
    Ok(results)
}

/// Traces a single transaction using a guarded `TracingInspector`-based tracer.
fn trace_tx_with_tracing_inspector(
    env: &TracingEnv<'_>,
    block: &Block<OpTransaction>,
    state: &mut TraceState<'_>,
    tx_index: usize,
    tracer: &TracerKind,
    ctx: TraceExecutionContext,
) -> Result<GethTrace, TraceError> {
    let guard =
        GuardInspector::inactive(tracer.create_inspector(), ctx, tracer.struct_log_options());
    let mut executor = env.exec.start_executor_with_inspector(state, guard)?;
    replay_preceding_txs(&mut executor, env, tx_index)?;

    executor.inspector_mut().activate();

    let target_tx = &env.transactions[tx_index];
    let recovered_target = &target_tx.inner.inner;
    let tx_gas_limit = target_tx.inner.gas_limit();
    let tx_hash = target_tx.inner.tx_hash();

    let outcome = run_guarded_tx!(executor, recovered_target, tx_index, tx_hash);

    extract_trace_frame!(
        executor,
        tracer,
        outcome.inner.result_and_state,
        tx_gas_limit,
        tx_info_at(block, target_tx, tx_index)
    )
    .map_err(TraceError::from)
}

// Public API - Geth-style Tracing
/// Traces a block execution with detailed inspector data under the given execution bounds.
///
/// Uses a **single executor** for all transactions to preserve the DynamicGasCost
/// bucket cache across transactions, matching the validator's single-executor
/// behaviour.
#[instrument(skip_all, name = "trace_block", fields(block_number = block.header.number, block_hash = %block.header.hash))]
pub fn trace_block(
    chain_spec: &ChainSpec,
    block: &Block<OpTransaction>,
    witness: &LightWitnessExecutor,
    contracts: &HashMap<B256, Bytecode>,
    opts: GethDebugTracingOptions,
    ctx: TraceExecutionContext,
) -> Result<Vec<TraceResult>, TraceError> {
    ctx.check_runtime()?;
    let env = TracingEnv::new(chain_spec, block, witness, contracts)?;

    trace!(tx_count = env.transactions.len(), "Starting block trace");

    let cache_db = CacheDB::new(&env.db);
    let mut state = State::builder().with_database_ref(&cache_db).build();

    let GethDebugTracingOptions { tracer, tracer_config, .. } = &opts;

    let results = if let Some(tracer) = tracer {
        match tracer {
            GethDebugTracerType::BuiltInTracer(builtin) => match builtin {
                GethDebugBuiltInTracerType::NoopTracer => env
                    .transactions
                    .iter()
                    .map(|tx| TraceResult::Success {
                        result: GethTrace::NoopTracer(NoopFrame::default()),
                        tx_hash: Some(tx.inner.tx_hash()),
                    })
                    .collect(),

                GethDebugBuiltInTracerType::CallTracer |
                GethDebugBuiltInTracerType::PreStateTracer |
                GethDebugBuiltInTracerType::FlatCallTracer |
                GethDebugBuiltInTracerType::Erc7562Tracer => trace_block_with_tracing_inspector(
                    &env,
                    block,
                    &mut state,
                    &builtin_tracer_kind(*builtin, tracer_config)?,
                    ctx,
                )?,

                GethDebugBuiltInTracerType::FourByteTracer => {
                    let guard = GuardInspector::new(FourByteInspector::default(), ctx, None);
                    let mut executor = env.exec.start_executor_with_inspector(&mut state, guard)?;

                    let mut results = Vec::with_capacity(env.transactions.len());
                    for (index, tx) in env.transactions.iter().enumerate() {
                        let tx_hash = tx.inner.tx_hash();
                        let recovered_tx = &tx.inner.inner;
                        trace!(tx_index = index, tx_hash = %tx_hash, "Tracing transaction");

                        let outcome = run_guarded_tx!(executor, recovered_tx, index, tx_hash);
                        executor.inspector_mut().check_before_tx()?;
                        let frame = FourByteFrame::from(executor.inspector().inner());
                        let _ =
                            executor.inspector_mut().replace_inner(FourByteInspector::default());
                        executor.evm.db_mut().commit(outcome.inner.result_and_state.state);
                        results.push(TraceResult::Success {
                            result: frame.into(),
                            tx_hash: Some(tx_hash),
                        });
                    }
                    results
                }

                GethDebugBuiltInTracerType::MuxTracer => {
                    let inspector = mux_inspector(tracer_config)?;
                    let template = inspector.clone();
                    let guard = GuardInspector::new(inspector, ctx, None);

                    let mut executor = env.exec.start_executor_with_inspector(&mut state, guard)?;

                    let mut results = Vec::with_capacity(env.transactions.len());
                    for (index, tx) in env.transactions.iter().enumerate() {
                        let tx_hash = tx.inner.tx_hash();
                        let recovered_tx = &tx.inner.inner;
                        let info = tx_info_at(block, tx, index);
                        trace!(tx_index = index, tx_hash = %tx_hash, "Tracing transaction");

                        let outcome = run_guarded_tx!(executor, recovered_tx, index, tx_hash);
                        executor.inspector_mut().check_before_tx()?;
                        let result_and_state = outcome.inner.result_and_state;

                        let mux_result = {
                            let db = executor.evm.db();
                            let inspector = executor.inspector().inner();
                            inspector.try_into_mux_frame(&result_and_state, db, info)
                        };

                        let _ = executor.inspector_mut().replace_inner(template.clone());
                        executor.evm.db_mut().commit(result_and_state.state);

                        match mux_result {
                            Ok(frame) => {
                                results.push(TraceResult::Success {
                                    result: frame.into(),
                                    tx_hash: Some(tx_hash),
                                });
                            }
                            Err(e) => {
                                return Err(frame_build_error("MuxFrame creation failed", e).into());
                            }
                        }
                    }
                    results
                }
            },

            GethDebugTracerType::JsTracer(_) => {
                return Err(request_error("Unsupported tracer", "jsTracer"));
            }
        }
    } else {
        trace_block_with_tracing_inspector(
            &env,
            block,
            &mut state,
            &TracerKind::Default(opts),
            ctx,
        )?
    };

    trace!(traced_count = results.len(), "Block trace completed");

    Ok(results)
}

/// Traces a single transaction execution using LightWitness under the given execution bounds.
///
/// Uses a **single executor** for pre-execution changes, preceding transactions,
/// and the target transaction to preserve the DynamicGasCost bucket cache,
/// matching the validator's single-executor behaviour.
#[instrument(skip_all, name = "trace_tx", fields(block_number = block.header.number, tx_index))]
pub fn trace_transaction(
    chain_spec: &ChainSpec,
    block: &Block<OpTransaction>,
    tx_index: usize,
    witness: &LightWitnessExecutor,
    contracts: &HashMap<B256, Bytecode>,
    opts: GethDebugTracingOptions,
    ctx: TraceExecutionContext,
) -> Result<GethTrace, TraceError> {
    ctx.check_runtime()?;
    let env = TracingEnv::new(chain_spec, block, witness, contracts)?;

    if tx_index >= env.transactions.len() {
        return Err(ValidationError::BlockIncomplete.into());
    }

    let target_tx = &env.transactions[tx_index];
    let tx_hash = target_tx.inner.tx_hash();
    trace!(%tx_hash, "Starting transaction trace");

    let cache_db = CacheDB::new(&env.db);
    let mut state = State::builder().with_database_ref(&cache_db).build();

    let GethDebugTracingOptions { tracer, tracer_config, .. } = &opts;
    let recovered_target = &target_tx.inner.inner;
    let info = tx_info_at(block, target_tx, tx_index);

    if let Some(tracer) = tracer {
        return match tracer {
            GethDebugTracerType::BuiltInTracer(builtin) => match builtin {
                GethDebugBuiltInTracerType::NoopTracer => {
                    Ok(GethTrace::NoopTracer(NoopFrame::default()))
                }

                GethDebugBuiltInTracerType::CallTracer |
                GethDebugBuiltInTracerType::PreStateTracer |
                GethDebugBuiltInTracerType::FlatCallTracer |
                GethDebugBuiltInTracerType::Erc7562Tracer => trace_tx_with_tracing_inspector(
                    &env,
                    block,
                    &mut state,
                    tx_index,
                    &builtin_tracer_kind(*builtin, tracer_config)?,
                    ctx,
                ),

                GethDebugBuiltInTracerType::FourByteTracer => {
                    let guard = GuardInspector::inactive(FourByteInspector::default(), ctx, None);
                    let mut executor = env.exec.start_executor_with_inspector(&mut state, guard)?;
                    replay_preceding_txs(&mut executor, &env, tx_index)?;

                    executor.inspector_mut().activate();
                    let _ = run_guarded_tx!(executor, recovered_target, tx_index, tx_hash);
                    executor.inspector_mut().check_before_tx()?;
                    let frame = FourByteFrame::from(executor.inspector().inner());
                    Ok(frame.into())
                }

                GethDebugBuiltInTracerType::MuxTracer => {
                    let inspector = mux_inspector(tracer_config)?;
                    let guard = GuardInspector::inactive(inspector, ctx, None);

                    let mut executor = env.exec.start_executor_with_inspector(&mut state, guard)?;
                    replay_preceding_txs(&mut executor, &env, tx_index)?;

                    executor.inspector_mut().activate();
                    let outcome = run_guarded_tx!(executor, recovered_target, tx_index, tx_hash);
                    executor.inspector_mut().check_before_tx()?;
                    let result_and_state = outcome.inner.result_and_state;

                    let db = executor.evm.db();
                    let inspector = executor.inspector().inner();
                    inspector
                        .try_into_mux_frame(&result_and_state, db, info)
                        .map(|frame| frame.into())
                        .map_err(|e| frame_build_error("MuxFrame creation failed", e).into())
                }
            },

            GethDebugTracerType::JsTracer(_) => {
                Err(request_error("Unsupported tracer", "jsTracer"))
            }
        };
    }

    // Default: struct logger tracer
    trace_tx_with_tracing_inspector(
        &env,
        block,
        &mut state,
        tx_index,
        &TracerKind::Default(opts),
        ctx,
    )
}

// Public API - Parity-style Tracing
/// Computes Parity-style traces for all transactions in a block using LightWitness.
///
/// Uses a **single executor** for all transactions to preserve the DynamicGasCost
/// bucket cache, matching the validator's single-executor behaviour.
#[instrument(skip_all, name = "parity_trace_block_light", fields(block_number = block.header.number))]
pub fn parity_trace_block(
    chain_spec: &ChainSpec,
    block: &Block<OpTransaction>,
    witness: &LightWitnessExecutor,
    contracts: &HashMap<B256, Bytecode>,
    ctx: TraceExecutionContext,
) -> Result<Vec<LocalizedTransactionTrace>, TraceError> {
    ctx.check_runtime()?;
    let env = TracingEnv::new(chain_spec, block, witness, contracts)?;

    let cache_db = CacheDB::new(&env.db);
    let mut state = State::builder().with_database_ref(&cache_db).build();

    let guard = GuardInspector::new(
        TracingInspector::new(TracingInspectorConfig::default_parity()),
        ctx,
        None,
    );
    let mut executor = env.exec.start_executor_with_inspector(&mut state, guard)?;

    let mut all_traces = Vec::new();

    for (index, tx) in env.transactions.iter().enumerate() {
        let tx_hash = tx.inner.tx_hash();
        let recovered_tx = &tx.inner.inner;
        let info = tx_info_at(block, tx, index);

        let outcome = run_guarded_tx!(executor, recovered_tx, index, tx_hash);
        executor.inspector_mut().check_before_tx()?;
        let state_changes = outcome.inner.result_and_state.state;
        let traces = executor
            .inspector_mut()
            .replace_inner(TracingInspector::new(TracingInspectorConfig::default_parity()))
            .into_parity_builder()
            .into_localized_transaction_traces(info);
        all_traces.extend(traces);

        executor.evm.db_mut().commit(state_changes);
    }

    Ok(all_traces)
}

/// Traces a single transaction with Parity-style tracing using LightWitness.
///
/// Uses a **single executor** for pre-execution changes, preceding transactions,
/// and the target transaction to preserve the DynamicGasCost bucket cache.
#[instrument(skip_all, name = "parity_trace_tx_light", fields(block_number = block.header.number, tx_index))]
pub fn parity_trace_transaction(
    chain_spec: &ChainSpec,
    block: &Block<OpTransaction>,
    tx_index: usize,
    witness: &LightWitnessExecutor,
    contracts: &HashMap<B256, Bytecode>,
    ctx: TraceExecutionContext,
) -> Result<Vec<LocalizedTransactionTrace>, TraceError> {
    ctx.check_runtime()?;
    let env = TracingEnv::new(chain_spec, block, witness, contracts)?;

    if tx_index >= env.transactions.len() {
        return Err(ValidationError::BlockIncomplete.into());
    }

    let cache_db = CacheDB::new(&env.db);
    let mut state = State::builder().with_database_ref(&cache_db).build();

    let guard = GuardInspector::inactive(
        TracingInspector::new(TracingInspectorConfig::default_parity()),
        ctx,
        None,
    );
    let mut executor = env.exec.start_executor_with_inspector(&mut state, guard)?;
    replay_preceding_txs(&mut executor, &env, tx_index)?;

    executor.inspector_mut().activate();

    let target_tx = &env.transactions[tx_index];
    let tx_hash = target_tx.inner.tx_hash();
    let recovered_tx = &target_tx.inner.inner;
    let info = tx_info_at(block, target_tx, tx_index);

    let _outcome = run_guarded_tx!(executor, recovered_tx, tx_index, tx_hash);
    executor.inspector_mut().check_before_tx()?;
    let traces = executor
        .inspector_mut()
        .replace_inner(TracingInspector::new(TracingInspectorConfig::default_parity()))
        .into_parity_builder()
        .into_localized_transaction_traces(info);
    Ok(traces)
}

/// Adds accounts that were accessed but not modified to the prestate diff trace.
fn add_accessed_unchanged_accounts<DB: DatabaseRef>(
    frame: PreStateFrame,
    state_changes: &EvmState,
    db: &DB,
) -> PreStateFrame {
    match frame {
        PreStateFrame::Diff(mut diff) => {
            for (addr, account) in state_changes.iter() {
                if diff.pre.contains_key(addr) || diff.post.contains_key(addr) {
                    continue;
                }

                if !account.is_touched() {
                    continue;
                }

                if let Ok(Some(account_info)) = db.basic_ref(*addr) {
                    let code = account_info.code.as_ref().map(|c| c.original_bytes());
                    let pre_state = AccountState::from_account_info(
                        account_info.nonce,
                        account_info.balance,
                        code,
                    );
                    diff.pre.insert(*addr, pre_state);
                    diff.post.insert(*addr, AccountState::default());
                }
            }
            PreStateFrame::Diff(diff)
        }
        other => other,
    }
}
