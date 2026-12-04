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
    pool::{
        MAX_TRACE_CONCURRENT, TracePool, clamp_trace_max_concurrent, default_trace_max_concurrent,
    },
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

/// Replays the transactions preceding `tx_index` through `executor` under the inactive guard's
/// deadline and cancellation checks, then activates the guard's recording and output caps for
/// the target transaction.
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
        executor.inspector_mut().checkpoint()?;
        let res = executor.execute_transaction(&tx.inner.inner);
        executor.inspector_mut().checkpoint()?;
        res.map_err(ValidationError::BlockReplayFailed)?;
    }
    executor.inspector_mut().activate();
    Ok(())
}

/// Runs one transaction under a [`GuardInspector`], surfacing any [`TraceAbort`] (recorded
/// during execution, or cancellation/deadline reached by its end) ahead of `BlockReplayFailed`,
/// so a bounded halt never misclassifies healthy block data and no frame is built past the
/// request's deadline.
macro_rules! run_guarded_tx {
    ($executor:ident, $tx:expr, $index:expr, $tx_hash:expr) => {{
        $executor.inspector_mut().checkpoint()?;
        let run_res = $executor.run_transaction($tx);
        $executor.inspector_mut().checkpoint()?;
        run_res.map_err(|e| TraceError::from(tx_replay_failure($index, $tx_hash, e)))?
    }};
}

/// Extracts the traced transaction's frame from the executor's guarded `TracingInspector`,
/// checking runtime bounds immediately before and after invoking the upstream builder.
macro_rules! extract_trace_frame {
    ($executor:ident, $tracer:expr, $result_and_state:expr, $tx_gas_limit:expr, $info:expr) => {{
        let result_and_state = &$result_and_state;
        let frame_res: Result<GethTrace, TraceError> = match $tracer {
            TracerKind::Call(call_config) => {
                let gas_used = result_and_state.result.tx_gas_used();
                $executor
                    .inspector_mut()
                    .build_with_mut(|inspector, _| {
                        inspector.set_transaction_gas_limit($tx_gas_limit);
                        Ok::<_, TraceAbort>(GethTrace::from(
                            inspector.geth_builder().geth_call_traces(*call_config, gas_used),
                        ))
                    })
                    .map_err(TraceError::from)
            }
            TracerKind::PreState(prestate_config) => {
                $executor.inspector_mut().build_with_mut(|inspector, _| {
                    inspector.set_transaction_gas_limit($tx_gas_limit);
                    Ok::<_, TraceAbort>(())
                })?;
                let db = $executor.evm.db();
                $executor.inspector().build_with(|inspector, ctx| {
                    let frame = inspector
                        .geth_builder()
                        .geth_prestate_traces(result_and_state, prestate_config, db)
                        .map_err(|e| frame_build_error("PreState trace failed", e))?;
                    let frame = if prestate_config.is_diff_mode() {
                        add_accessed_unchanged_accounts(frame, &result_and_state.state, db, ctx)?
                    } else {
                        frame
                    };
                    Ok::<_, TraceError>(GethTrace::from(frame))
                })
            }
            TracerKind::FlatCall(_) => $executor
                .inspector_mut()
                .build_with_taken($tracer.create_inspector(), |inspector| {
                    let frame: alloy_rpc_types_trace::geth::call::FlatCallFrame = inspector
                        .with_transaction_gas_limit($tx_gas_limit)
                        .into_parity_builder()
                        .into_localized_transaction_traces($info);
                    GethTrace::from(frame)
                })
                .map_err(TraceError::from),
            TracerKind::Default(opts) => {
                let gas_used = result_and_state.result.tx_gas_used();
                let return_value = result_and_state.result.output().cloned().unwrap_or_default();
                $executor
                    .inspector_mut()
                    .build_with_mut(|inspector, _| {
                        inspector.set_transaction_gas_limit($tx_gas_limit);
                        Ok::<_, TraceAbort>(GethTrace::from(inspector.geth_builder().geth_traces(
                            gas_used,
                            return_value,
                            opts.config,
                        )))
                    })
                    .map_err(TraceError::from)
            }
        };
        frame_res
    }};
}

/// Verifies `tx_index` is in range and its transaction hash matches `expected_tx_hash`.
fn verify_target_tx(
    env: &TracingEnv<'_>,
    tx_index: usize,
    expected_tx_hash: B256,
) -> Result<(), TraceError> {
    let Some(target_tx) = env.transactions.get(tx_index) else {
        return Err(ValidationError::BlockIncomplete.into());
    };
    let actual_tx_hash = target_tx.inner.tx_hash();
    if actual_tx_hash != expected_tx_hash {
        return Err(TraceError::Request(format!(
            "transaction hash mismatch at index {tx_index}: expected {expected_tx_hash}, found \
             {actual_tx_hash}"
        )));
    }
    Ok(())
}

/// Traces all transactions in a block using a guarded `TracingInspector`-based tracer, streaming
/// each transaction's [`TraceResult`] to `on_result` so the trace struct drops immediately after
/// it is consumed.
fn trace_block_with_tracing_inspector(
    env: &TracingEnv<'_>,
    block: &Block<OpTransaction>,
    state: &mut TraceState<'_>,
    tracer: &TracerKind,
    ctx: TraceExecutionContext,
    on_result: &mut impl FnMut(TraceResult) -> Result<(), TraceError>,
) -> Result<(), TraceError> {
    let guard =
        GuardInspector::new(tracer.create_inspector(), ctx, tracer.struct_log_options(), true);
    let mut executor = env.exec.start_executor_with_inspector(state, guard)?;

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

        on_result(TraceResult::Success { result: trace_result, tx_hash: Some(tx_hash) })?;

        // FlatCall already swapped in a fresh inner inspector via `build_with_taken`.
        if !matches!(tracer, TracerKind::FlatCall(_)) {
            let _ = executor.inspector_mut().replace_inner(tracer.create_inspector());
        }
        executor.evm.db_mut().commit(result_and_state.state);
    }
    Ok(())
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
        GuardInspector::new(tracer.create_inspector(), ctx, tracer.struct_log_options(), false);
    let mut executor = env.exec.start_executor_with_inspector(state, guard)?;
    replay_preceding_txs(&mut executor, env, tx_index)?;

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
}

// Public API - Geth-style Tracing
/// Traces a block execution under the given execution bounds, streaming each transaction's
/// [`TraceResult`] directly to `on_result` and aborting immediately if `on_result` fails.
///
/// Uses a **single executor** for all transactions to preserve the DynamicGasCost
/// bucket cache across transactions, matching the validator's single-executor
/// behaviour.
#[instrument(skip_all, name = "trace_block", fields(block_number = block.header.number, block_hash = %block.header.hash))]
pub fn trace_block_with_sink<F>(
    chain_spec: &ChainSpec,
    block: &Block<OpTransaction>,
    witness: &LightWitnessExecutor,
    contracts: &HashMap<B256, Bytecode>,
    opts: GethDebugTracingOptions,
    ctx: TraceExecutionContext,
    mut on_result: F,
) -> Result<(), TraceError>
where
    F: FnMut(TraceResult) -> Result<(), TraceError>,
{
    ctx.check_runtime()?;
    let env = TracingEnv::new(chain_spec, block, witness, contracts)?;

    trace!(tx_count = env.transactions.len(), "Starting block trace");

    let cache_db = CacheDB::new(&env.db);
    let mut state = State::builder().with_database_ref(&cache_db).build();

    let GethDebugTracingOptions { tracer, tracer_config, .. } = &opts;

    if let Some(tracer) = tracer {
        match tracer {
            GethDebugTracerType::BuiltInTracer(builtin) => match builtin {
                GethDebugBuiltInTracerType::NoopTracer => {
                    for tx in env.transactions {
                        ctx.check_runtime()?;
                        on_result(TraceResult::Success {
                            result: GethTrace::NoopTracer(NoopFrame::default()),
                            tx_hash: Some(tx.inner.tx_hash()),
                        })?;
                    }
                }

                GethDebugBuiltInTracerType::CallTracer |
                GethDebugBuiltInTracerType::PreStateTracer |
                GethDebugBuiltInTracerType::FlatCallTracer |
                GethDebugBuiltInTracerType::Erc7562Tracer => trace_block_with_tracing_inspector(
                    &env,
                    block,
                    &mut state,
                    &builtin_tracer_kind(*builtin, tracer_config)?,
                    ctx,
                    &mut on_result,
                )?,

                GethDebugBuiltInTracerType::FourByteTracer => {
                    let guard = GuardInspector::new(FourByteInspector::default(), ctx, None, true);
                    let mut executor = env.exec.start_executor_with_inspector(&mut state, guard)?;

                    for (index, tx) in env.transactions.iter().enumerate() {
                        let tx_hash = tx.inner.tx_hash();
                        let recovered_tx = &tx.inner.inner;
                        trace!(tx_index = index, tx_hash = %tx_hash, "Tracing transaction");

                        let outcome = run_guarded_tx!(executor, recovered_tx, index, tx_hash);
                        let frame = executor.inspector().build_with(|inspector, _| {
                            Ok::<_, TraceAbort>(FourByteFrame::from(inspector))
                        })?;
                        let _ =
                            executor.inspector_mut().replace_inner(FourByteInspector::default());
                        executor.evm.db_mut().commit(outcome.inner.result_and_state.state);
                        on_result(TraceResult::Success {
                            result: frame.into(),
                            tx_hash: Some(tx_hash),
                        })?;
                    }
                }

                GethDebugBuiltInTracerType::MuxTracer => {
                    let inspector = mux_inspector(tracer_config)?;
                    let template = inspector.clone();
                    let guard = GuardInspector::new(inspector, ctx, None, true);

                    let mut executor = env.exec.start_executor_with_inspector(&mut state, guard)?;

                    for (index, tx) in env.transactions.iter().enumerate() {
                        let tx_hash = tx.inner.tx_hash();
                        let recovered_tx = &tx.inner.inner;
                        let info = tx_info_at(block, tx, index);
                        trace!(tx_index = index, tx_hash = %tx_hash, "Tracing transaction");

                        let outcome = run_guarded_tx!(executor, recovered_tx, index, tx_hash);
                        let result_and_state = outcome.inner.result_and_state;

                        let mux_result = {
                            let db = executor.evm.db();
                            executor.inspector().build_with(|inspector, _| {
                                inspector.try_into_mux_frame(&result_and_state, db, info).map_err(
                                    |e| {
                                        TraceError::from(frame_build_error(
                                            "MuxFrame creation failed",
                                            e,
                                        ))
                                    },
                                )
                            })
                        };

                        let _ = executor.inspector_mut().replace_inner(template.clone());
                        executor.evm.db_mut().commit(result_and_state.state);

                        let frame = mux_result?;
                        on_result(TraceResult::Success {
                            result: frame.into(),
                            tx_hash: Some(tx_hash),
                        })?;
                    }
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
            &mut on_result,
        )?;
    }

    trace!(traced_count = env.transactions.len(), "Block trace completed");

    Ok(())
}

/// Convenience wrapper collecting [`trace_block_with_sink`] output into a `Vec` for tests.
#[cfg(test)]
pub fn trace_block(
    chain_spec: &ChainSpec,
    block: &Block<OpTransaction>,
    witness: &LightWitnessExecutor,
    contracts: &HashMap<B256, Bytecode>,
    opts: GethDebugTracingOptions,
    ctx: TraceExecutionContext,
) -> Result<Vec<TraceResult>, TraceError> {
    let mut results = Vec::with_capacity(block.transactions.len());
    trace_block_with_sink(chain_spec, block, witness, contracts, opts, ctx, |result| {
        results.push(result);
        Ok(())
    })?;
    Ok(results)
}

/// Traces a single transaction execution using LightWitness under the given execution bounds.
///
/// Uses a **single executor** for pre-execution changes, preceding transactions,
/// and the target transaction to preserve the DynamicGasCost bucket cache,
/// matching the validator's single-executor behaviour.
#[instrument(skip_all, name = "trace_tx", fields(block_number = block.header.number, tx_index))]
#[allow(clippy::too_many_arguments)]
pub fn trace_transaction(
    chain_spec: &ChainSpec,
    block: &Block<OpTransaction>,
    tx_index: usize,
    expected_tx_hash: B256,
    witness: &LightWitnessExecutor,
    contracts: &HashMap<B256, Bytecode>,
    opts: GethDebugTracingOptions,
    ctx: TraceExecutionContext,
) -> Result<GethTrace, TraceError> {
    ctx.check_runtime()?;
    let env = TracingEnv::new(chain_spec, block, witness, contracts)?;
    verify_target_tx(&env, tx_index, expected_tx_hash)?;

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
                    let guard = GuardInspector::new(FourByteInspector::default(), ctx, None, false);
                    let mut executor = env.exec.start_executor_with_inspector(&mut state, guard)?;
                    replay_preceding_txs(&mut executor, &env, tx_index)?;

                    let _ = run_guarded_tx!(executor, recovered_target, tx_index, tx_hash);
                    let frame = executor.inspector().build_with(|inspector, _| {
                        Ok::<_, TraceAbort>(FourByteFrame::from(inspector))
                    })?;
                    Ok(frame.into())
                }

                GethDebugBuiltInTracerType::MuxTracer => {
                    let inspector = mux_inspector(tracer_config)?;
                    let guard = GuardInspector::new(inspector, ctx, None, false);

                    let mut executor = env.exec.start_executor_with_inspector(&mut state, guard)?;
                    replay_preceding_txs(&mut executor, &env, tx_index)?;

                    let outcome = run_guarded_tx!(executor, recovered_target, tx_index, tx_hash);
                    let result_and_state = outcome.inner.result_and_state;

                    let db = executor.evm.db();
                    executor
                        .inspector()
                        .build_with(|inspector, _| {
                            inspector.try_into_mux_frame(&result_and_state, db, info).map_err(|e| {
                                TraceError::from(frame_build_error("MuxFrame creation failed", e))
                            })
                        })
                        .map(GethTrace::from)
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
/// Computes Parity-style traces for all transactions in a block using LightWitness, streaming
/// each [`LocalizedTransactionTrace`] directly to `on_trace` and aborting immediately if
/// `on_trace` fails.
///
/// Uses a **single executor** for all transactions to preserve the DynamicGasCost
/// bucket cache, matching the validator's single-executor behaviour.
#[instrument(skip_all, name = "parity_trace_block_light", fields(block_number = block.header.number))]
pub fn parity_trace_block_with_sink<F>(
    chain_spec: &ChainSpec,
    block: &Block<OpTransaction>,
    witness: &LightWitnessExecutor,
    contracts: &HashMap<B256, Bytecode>,
    ctx: TraceExecutionContext,
    mut on_trace: F,
) -> Result<(), TraceError>
where
    F: FnMut(LocalizedTransactionTrace) -> Result<(), TraceError>,
{
    ctx.check_runtime()?;
    let env = TracingEnv::new(chain_spec, block, witness, contracts)?;

    let cache_db = CacheDB::new(&env.db);
    let mut state = State::builder().with_database_ref(&cache_db).build();

    let guard = GuardInspector::new(
        TracingInspector::new(TracingInspectorConfig::default_parity()),
        ctx,
        None,
        true,
    );
    let mut executor = env.exec.start_executor_with_inspector(&mut state, guard)?;

    for (index, tx) in env.transactions.iter().enumerate() {
        let tx_hash = tx.inner.tx_hash();
        let recovered_tx = &tx.inner.inner;
        let info = tx_info_at(block, tx, index);

        let outcome = run_guarded_tx!(executor, recovered_tx, index, tx_hash);
        let state_changes = outcome.inner.result_and_state.state;
        let traces = executor.inspector_mut().build_with_taken(
            TracingInspector::new(TracingInspectorConfig::default_parity()),
            |inspector| inspector.into_parity_builder().into_localized_transaction_traces(info),
        )?;
        for (i, trace) in traces.into_iter().enumerate() {
            if i & 0xFF == 0 {
                executor.inspector_mut().checkpoint()?;
            }
            on_trace(trace)?;
        }

        executor.evm.db_mut().commit(state_changes);
    }

    Ok(())
}

/// Convenience wrapper collecting [`parity_trace_block_with_sink`] output into a `Vec` for tests.
#[cfg(test)]
pub fn parity_trace_block(
    chain_spec: &ChainSpec,
    block: &Block<OpTransaction>,
    witness: &LightWitnessExecutor,
    contracts: &HashMap<B256, Bytecode>,
    ctx: TraceExecutionContext,
) -> Result<Vec<LocalizedTransactionTrace>, TraceError> {
    let mut all_traces = Vec::new();
    parity_trace_block_with_sink(chain_spec, block, witness, contracts, ctx, |trace| {
        all_traces.push(trace);
        Ok(())
    })?;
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
    expected_tx_hash: B256,
    witness: &LightWitnessExecutor,
    contracts: &HashMap<B256, Bytecode>,
    ctx: TraceExecutionContext,
) -> Result<Vec<LocalizedTransactionTrace>, TraceError> {
    ctx.check_runtime()?;
    let env = TracingEnv::new(chain_spec, block, witness, contracts)?;
    verify_target_tx(&env, tx_index, expected_tx_hash)?;

    let cache_db = CacheDB::new(&env.db);
    let mut state = State::builder().with_database_ref(&cache_db).build();

    let guard = GuardInspector::new(
        TracingInspector::new(TracingInspectorConfig::default_parity()),
        ctx,
        None,
        false,
    );
    let mut executor = env.exec.start_executor_with_inspector(&mut state, guard)?;
    replay_preceding_txs(&mut executor, &env, tx_index)?;

    let target_tx = &env.transactions[tx_index];
    let tx_hash = target_tx.inner.tx_hash();
    let recovered_tx = &target_tx.inner.inner;
    let info = tx_info_at(block, target_tx, tx_index);

    let _outcome = run_guarded_tx!(executor, recovered_tx, tx_index, tx_hash);
    executor
        .inspector_mut()
        .build_with_taken(
            TracingInspector::new(TracingInspectorConfig::default_parity()),
            |inspector| inspector.into_parity_builder().into_localized_transaction_traces(info),
        )
        .map_err(TraceError::from)
}

/// Adds accounts that were accessed but not modified to the prestate diff trace, checking `ctx`
/// periodically so large state touch sets observe deadline expiry and cancellation.
///
/// Matches mega-reth behavior: `revm-inspectors`'s `geth_prestate_diff_traces` drops touched
/// accounts whose pre and post states are identical via `retain_changed()`.
fn add_accessed_unchanged_accounts<DB: DatabaseRef>(
    frame: PreStateFrame,
    state_changes: &EvmState,
    db: &DB,
    ctx: &TraceExecutionContext,
) -> Result<PreStateFrame, TraceAbort> {
    const CHECK_INTERVAL_MASK: usize = 0xFF;
    match frame {
        PreStateFrame::Diff(mut diff) => {
            for (idx, (addr, account)) in state_changes.iter().enumerate() {
                if idx & CHECK_INTERVAL_MASK == 0 {
                    ctx.check_runtime()?;
                }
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
            Ok(PreStateFrame::Diff(diff))
        }
        other => Ok(other),
    }
}
