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
//! A keyless deployment runs its constructor in a sandbox EVM nested in the intercepted
//! `KeylessDeploy` call. The sandbox runs under the same bounds, and every tracer that records
//! into a [`TracingInspector`] shows its frames beneath that call.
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

mod builder;
mod guard;

use alloy_consensus::Transaction;
use alloy_evm::{Evm as _, block::BlockExecutor};
use alloy_primitives::{B256, map::HashMap};
use alloy_rpc_types_eth::{Block, BlockTransactions, TransactionInfo};
use alloy_rpc_types_trace::{
    geth::{
        FourByteFrame, GethDebugBuiltInTracerType, GethDebugTracerConfig, GethDebugTracerType,
        GethDebugTracingOptions, GethDefaultTracingOptions, GethTrace, NoopFrame, TraceResult,
        call::{CallConfig, FlatCallConfig},
        pre_state::PreStateConfig,
    },
    parity::LocalizedTransactionTrace,
};
use eyre::Result;
use op_alloy_network::TransactionResponse;
use op_alloy_rpc_types::Transaction as OpTransaction;
use revm::{
    DatabaseCommit, Inspector,
    database::{CacheDB, State},
    state::Bytecode,
};
use revm_inspectors::tracing::{FourByteInspector, TracingInspector, TracingInspectorConfig};
use stateless_core::{
    ChainConfig,
    evm_database::{WitnessDatabase, WitnessExtEnvs, WitnessExternalEnv},
    executor::{TracedExecutor, ValidationError},
    light_witness::{LightWitness, LightWitnessExecutor},
};
use tracing::{instrument, trace, warn};

pub use self::guard::{
    DEFAULT_TRACE_MAX_CALL_FRAMES, DEFAULT_TRACE_MAX_LOGS, DEFAULT_TRACE_MAX_STRUCT_LOG_BYTES,
    DEFAULT_TRACE_TIMEOUT_SECS, MAX_TRACE_CONCURRENT, MAX_TRACE_TIMEOUT_SECS, TraceAbort,
    TraceExecutionContext, TraceLimits, TracePool, default_trace_max_concurrent,
    parse_trace_timeout, safe_deadline,
};
use self::{
    builder::{
        GuardedMuxInspector, build_call_frame, build_default_frame, build_parity_traces,
        build_parity_traces_with_sink, build_prestate_frame,
    },
    guard::GuardInspector,
};

/// Returns distinct contract code hashes referenced by the witness, sorted for stable ordering.
pub fn extract_code_hashes(witness: &LightWitness) -> Vec<B256> {
    stateless_core::collect_code_hashes(&witness.kvs)
}

// TracerKind - Unified enum for TracingInspector-based tracers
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

    fn struct_log_options(&self) -> Option<GethDefaultTracingOptions> {
        match self {
            Self::Default(opts) => Some(opts.config),
            _ => None,
        }
    }
}

// Fast Tracing Environment Setup (for LightWitness)
/// Pre-built per-block execution inputs for fast tracing operations.
struct TracingEnv<'a> {
    chain_config: &'a ChainConfig,
    block: &'a Block<OpTransaction>,
    transactions: &'a [OpTransaction],
    /// SALT bucket capacities extracted once from the witness and moved into `mega-executor`
    /// without cloning.
    ext_envs: mega_evm::ExternalEnvs<WitnessExtEnvs>,
}

impl<'a> TracingEnv<'a> {
    fn new(
        chain_config: &'a ChainConfig,
        block: &'a Block<OpTransaction>,
        witness: &'a LightWitnessExecutor,
        contracts: &'a HashMap<B256, Bytecode>,
    ) -> Result<(Self, WitnessDatabase<'a, LightWitnessExecutor>), ValidationError> {
        let BlockTransactions::Full(transactions) = &block.transactions else {
            return Err(ValidationError::BlockIncomplete);
        };

        let ext_envs = WitnessExternalEnv::from_light_witness_executor(witness)
            .map_err(ValidationError::EnvOracleConstructionFailed)?
            .into_external_envs();

        // Witness DB built from the consensus header of the block this env was built from —
        // the single projection point, so it can never be paired with a different block's header.
        let db = WitnessDatabase { header: &block.header.inner, witness, contracts };

        Ok((Self { chain_config, block, transactions, ext_envs }, db))
    }

    fn start_executor<'s, DB, I>(
        self,
        state: &'s mut State<DB>,
        guard: GuardInspector<I>,
    ) -> Result<TracedExecutor<'s, 'a, DB, WitnessExtEnvs, GuardInspector<I>>, ValidationError>
    where
        DB: alloy_evm::Database + 's,
        I: guard::TraceRecorder
            + Inspector<mega_evm::MegaContext<&'s mut State<DB>, WitnessExtEnvs>>
            + 's,
    {
        guard.start_executor(self.chain_config, &self.block.header.inner, state, self.ext_envs)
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
/// [`Self::Data`] and [`Self::Panic`] may evict the block's entry from the block-data cache.
/// [`Self::Request`], [`Self::ResponseTooLarge`], and [`Self::Aborted`] say nothing about the
/// block's data and never evict.
#[derive(Debug, thiserror::Error)]
pub enum TraceError {
    /// The request is at fault; the block data is fine.
    #[error("{0}")]
    Request(String),
    /// Serialized trace output exceeded the configured `--max-response-size` ceiling.
    #[error(
        "response exceeds the {limit}-byte limit; use a lighter tracer, or request fewer blocks \
         per batch"
    )]
    ResponseTooLarge { limit: usize },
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
/// output — nothing about the block's data. New sites pick a constructor by failure kind
/// instead of hand-assembling a [`TraceError`] variant.
fn request_error(context: &str, e: impl std::fmt::Debug) -> TraceError {
    TraceError::Request(format!("{context}: {e:?}"))
}

/// Data-attributable error for a trace frame that failed to build: the prestate/mux frame
/// builders fail only on witness/DB reads (`DB::Error`), so a failure indicates bad block
/// data just like a replay failure.
fn frame_build_error(context: &str, e: impl std::fmt::Debug) -> ValidationError {
    ValidationError::BlockReplayFailed(alloy_evm::block::BlockExecutionError::msg(format!(
        "{context}: {e:?}"
    )))
}

/// Logs and types a per-transaction replay failure. A canonical block's transactions
/// always execute (reverts included) against correct state, so a replay failure means the
/// witness/env data is bad — callers abort the trace with this data-attributable error so
/// the RPC layer drops the poisoned data, instead of returning a cacheable `Ok` full of
/// `TraceResult::Error` entries.
fn tx_replay_failure(
    index: usize,
    tx_hash: B256,
    e: alloy_evm::block::BlockExecutionError,
) -> ValidationError {
    warn!(tx_index = index, tx_hash = %tx_hash, %e, "Transaction trace failed");
    ValidationError::BlockReplayFailed(e)
}

/// Parses the mux `tracerConfig` and builds its inspector — the one home for the mux
/// construction path shared by the block and transaction dispatchers. Per-tx resets
/// clone the pristine inspector instead of re-parsing the config.
fn mux_inspector(tracer_config: &GethDebugTracerConfig) -> Result<GuardedMuxInspector, TraceError> {
    let config = tracer_config
        .clone()
        .into_mux_config()
        .map_err(|e| request_error("invalid muxTracer tracerConfig", e))?;
    // Since alloy 2.x, an unknown tracer name inside a mux config parses (as a JS
    // tracer key) and is only rejected here by the inspector — still config-attributable,
    // so the context matches the serde-failure wording.
    GuardedMuxInspector::try_from_config(config)
        .map_err(|e| request_error("invalid muxTracer tracerConfig", e))
}

/// Parses a config-reading builtin's `tracerConfig` into its [`TracerKind`] — the one
/// home for the strict-parse contract shared by the block and transaction dispatchers.
///
/// Defense in depth: RPC handlers already reject malformed configs via
/// `RequestShape::classify` (-32602) before the executor runs, so from the current entry
/// points this rejection is unreachable — but a malformed config must never silently
/// trace with default settings if a future entry point skips the boundary gate. The
/// executor guarantees only that much: its rejection surfaces as a request-attributable
/// [`TraceError`], not as the gate's `-32602` wire code.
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
        // Unsupported: normally rejected by `RequestShape::classify` (-32004) before
        // the executor runs; the dispatchers route it here so the message has one home.
        GethDebugBuiltInTracerType::Erc7562Tracer => {
            Err(request_error("Unsupported tracer", "erc7562Tracer"))
        }
        // Not TracingInspector tracers: the dispatchers execute these in their own arms
        // (mux via `mux_inspector`) and never route them here; kept total — a request
        // error rather than a panic.
        GethDebugBuiltInTracerType::FourByteTracer |
        GethDebugBuiltInTracerType::NoopTracer |
        GethDebugBuiltInTracerType::MuxTracer => {
            Err(request_error("tracer takes no typed tracerConfig here", builtin))
        }
    }
}

/// Replays transactions preceding `tx_index` under an inactive guard (enforcing deadline and
/// cancellation without recording), then activates recording and output caps for the target tx.
fn replay_preceding_txs<'a, 'c, DB, I>(
    executor: &mut TracedExecutor<'a, 'c, DB, WitnessExtEnvs, GuardInspector<I>>,
    transactions: &[OpTransaction],
    tx_index: usize,
) -> Result<(), TraceError>
where
    DB: alloy_evm::Database,
    I: Inspector<mega_evm::MegaContext<&'a mut State<DB>, WitnessExtEnvs>>,
{
    for tx in transactions.iter().take(tx_index) {
        executor.inspector().checkpoint()?;
        let res = executor.run_transaction(&tx.inner.inner);
        executor.inspector().checkpoint()?;
        let outcome = res.map_err(ValidationError::BlockReplayFailed)?;
        // State-only commit: matches the four streaming block-trace loops by skipping discarded
        // receipt/Bloom construction and cumulative `block_limiter` updates for already-sealed
        // canonical blocks.
        executor.evm_mut().db_mut().commit(outcome.inner.result_and_state.state);
    }
    executor.inspector_mut().activate();
    Ok(())
}

/// Verifies `tx_index` is in range and its transaction hash matches `expected_tx_hash`.
fn verify_target_tx(
    transactions: &[OpTransaction],
    tx_index: usize,
    expected_tx_hash: B256,
) -> Result<(), TraceError> {
    let Some(tx) = transactions.get(tx_index) else {
        return Err(ValidationError::BlockIncomplete.into());
    };
    let actual = tx.inner.tx_hash();
    if actual != expected_tx_hash {
        return Err(TraceError::Request(format!(
            "transaction hash mismatch at index {tx_index}: expected {expected_tx_hash}, found {actual}"
        )));
    }
    Ok(())
}

/// Runs one transaction under a [`GuardInspector`] and completes its recording with the keyless
/// sandbox it ran, surfacing any [`TraceAbort`] ahead of replay errors so a bounded halt never
/// evicts healthy block data.
macro_rules! run_guarded_tx {
    ($executor:ident, $tx:expr, $index:expr, $tx_hash:expr) => {{
        $executor.inspector().checkpoint()?;
        let run_res = $executor.run_transaction($tx);
        $executor.inspector_mut().finish_tx()?;
        run_res.map_err(|e| TraceError::from(tx_replay_failure($index, $tx_hash, e)))?
    }};
}

// TracingInspector-based helpers (shared by Call, PreState, FlatCall, Default)
/// Extracts the traced transaction's frame from the executor's guarded `TracingInspector` using
/// our linear-time, checkpointed builders.
macro_rules! extract_trace_frame {
    ($executor:ident, $tracer:expr, $result_and_state:expr, $tx_gas_limit:expr, $info:expr) => {{
        let result_and_state = &$result_and_state;
        let frame_res: Result<GethTrace, TraceError> = match $tracer {
            TracerKind::Call(call_config) => {
                let gas_used = result_and_state.result.tx_gas_used();
                $executor
                    .inspector_mut()
                    .build_with_mut(|inspector, ctx| {
                        inspector.set_transaction_gas_limit($tx_gas_limit);
                        build_call_frame(inspector.traces().nodes(), *call_config, gas_used, ctx)
                    })
                    .map(GethTrace::from)
                    .map_err(TraceError::from)
            }
            TracerKind::PreState(prestate_config) => {
                let db = $executor.evm().db();
                $executor
                    .inspector()
                    .build_with(|_, ctx| {
                        build_prestate_frame(&result_and_state.state, prestate_config, db, ctx)
                    })
                    .map(GethTrace::from)
            }
            TracerKind::FlatCall(_) => $executor
                .inspector_mut()
                .build_with_mut(|inspector, ctx| {
                    inspector.set_transaction_gas_limit($tx_gas_limit);
                    build_parity_traces(inspector.traces().nodes(), $info, ctx)
                })
                .map(GethTrace::from),
            TracerKind::Default(opts) => {
                let gas_used = result_and_state.result.tx_gas_used();
                let return_value = result_and_state.result.output().cloned().unwrap_or_default();
                $executor
                    .inspector_mut()
                    .build_with_mut(|inspector, ctx| {
                        inspector.set_transaction_gas_limit($tx_gas_limit);
                        build_default_frame(
                            inspector.traces().nodes(),
                            gas_used,
                            return_value,
                            &opts.config,
                            ctx,
                        )
                    })
                    .map(GethTrace::from)
                    .map_err(TraceError::from)
            }
        };
        frame_res
    }};
}

/// Traces all transactions in a block using a guarded `TracingInspector`-based tracer, streaming
/// each [`TraceResult`] to `on_result`.
fn trace_block_with_tracing_inspector(
    env: TracingEnv<'_>,
    state: &mut State<
        revm::database::WrapDatabaseRef<&CacheDB<&WitnessDatabase<'_, LightWitnessExecutor>>>,
    >,
    tracer: &TracerKind,
    ctx: TraceExecutionContext,
    on_result: &mut impl FnMut(TraceResult) -> Result<(), TraceError>,
) -> Result<(), TraceError> {
    let (block, transactions) = (env.block, env.transactions);
    let guard =
        GuardInspector::new(tracer.create_inspector(), ctx, tracer.struct_log_options(), true);
    let mut executor = env.start_executor(state, guard)?;

    for (index, tx) in transactions.iter().enumerate() {
        let tx_hash = tx.inner.tx_hash();
        let recovered_tx = &tx.inner.inner;
        trace!(tx_index = index, tx_hash = %tx_hash, "Tracing transaction");

        let outcome = run_guarded_tx!(executor, recovered_tx, index, tx_hash);
        let trace_result = extract_trace_frame!(
            executor,
            tracer,
            outcome.inner.result_and_state,
            tx.inner.gas_limit(),
            tx_info_at(block, tx, index)
        )?;

        let _ = executor.inspector_mut().replace_inner(tracer.create_inspector());
        // Commit state directly rather than via `commit_transaction_outcome`: block tracing
        // replays already-sealed canonical blocks without reading receipts or enforcing
        // cumulative block limits, so skipping receipt construction avoids per-tx log Bloom
        // hashing and retaining discarded logs (~12.5-15.6 MiB on log-heavy blocks) per worker.
        executor.evm_mut().db_mut().commit(outcome.inner.result_and_state.state);
        on_result(TraceResult::Success { result: trace_result, tx_hash: Some(tx_hash) })?;
    }
    Ok(())
}

/// Traces a single transaction using a guarded `TracingInspector`-based tracer.
fn trace_tx_with_tracing_inspector(
    env: TracingEnv<'_>,
    state: &mut State<
        revm::database::WrapDatabaseRef<&CacheDB<&WitnessDatabase<'_, LightWitnessExecutor>>>,
    >,
    tx_index: usize,
    tracer: &TracerKind,
    ctx: TraceExecutionContext,
) -> Result<GethTrace, TraceError> {
    let (block, transactions) = (env.block, env.transactions);
    let guard =
        GuardInspector::new(tracer.create_inspector(), ctx, tracer.struct_log_options(), false);
    let mut executor = env.start_executor(state, guard)?;
    replay_preceding_txs(&mut executor, transactions, tx_index)?;

    let target_tx = &transactions[tx_index];
    let outcome =
        run_guarded_tx!(executor, &target_tx.inner.inner, tx_index, target_tx.inner.tx_hash());

    extract_trace_frame!(
        executor,
        tracer,
        outcome.inner.result_and_state,
        target_tx.inner.gas_limit(),
        tx_info_at(block, target_tx, tx_index)
    )
}

// Public API - Geth-style Tracing
/// Traces a block execution under `ctx`, streaming each transaction's [`TraceResult`] directly to
/// `on_result` and aborting immediately if `on_result` fails.
///
/// Uses a **single executor** for all transactions to preserve the DynamicGasCost
/// bucket cache across transactions, matching the validator's single-executor
/// behaviour.
#[instrument(skip_all, name = "trace_block", fields(block_number = block.header.number, block_hash = %block.header.hash))]
pub fn trace_block_with_sink<F>(
    chain_config: &ChainConfig,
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
    let (env, db) = TracingEnv::new(chain_config, block, witness, contracts)?;
    let transactions = env.transactions;

    trace!(tx_count = transactions.len(), "Starting block trace");

    let cache_db = CacheDB::new(&db);
    let mut state = State::builder().with_database_ref(&cache_db).build();

    let GethDebugTracingOptions { tracer, tracer_config, .. } = &opts;

    if let Some(tracer) = tracer {
        match tracer {
            GethDebugTracerType::BuiltInTracer(builtin) => match builtin {
                GethDebugBuiltInTracerType::NoopTracer => {
                    for tx in transactions {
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
                    env,
                    &mut state,
                    &builtin_tracer_kind(*builtin, tracer_config)?,
                    ctx,
                    &mut on_result,
                )?,

                GethDebugBuiltInTracerType::FourByteTracer => {
                    let guard = GuardInspector::new(FourByteInspector::default(), ctx, None, true);
                    let mut executor = env.start_executor(&mut state, guard)?;

                    for (index, tx) in transactions.iter().enumerate() {
                        let tx_hash = tx.inner.tx_hash();
                        trace!(tx_index = index, tx_hash = %tx_hash, "Tracing transaction");

                        let outcome = run_guarded_tx!(executor, &tx.inner.inner, index, tx_hash);
                        let frame = executor.inspector().build_with(|inspector, _| {
                            Ok::<_, TraceAbort>(FourByteFrame::from(inspector))
                        })?;
                        let _ =
                            executor.inspector_mut().replace_inner(FourByteInspector::default());
                        // State-only commit: avoids building/retaining discarded receipts and
                        // computing per-tx log Blooms (see `trace_block_with_tracing_inspector`).
                        executor.evm_mut().db_mut().commit(outcome.inner.result_and_state.state);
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
                    let mut executor = env.start_executor(&mut state, guard)?;

                    for (index, tx) in transactions.iter().enumerate() {
                        let tx_hash = tx.inner.tx_hash();
                        let info = tx_info_at(block, tx, index);
                        trace!(tx_index = index, tx_hash = %tx_hash, "Tracing transaction");

                        let outcome = run_guarded_tx!(executor, &tx.inner.inner, index, tx_hash);
                        let frame = {
                            let db = executor.evm().db();
                            executor.inspector().build_with(|inspector, ctx| {
                                inspector.build_mux_frame(
                                    &outcome.inner.result_and_state,
                                    db,
                                    info,
                                    ctx,
                                )
                            })
                        }?;
                        let _ = executor.inspector_mut().replace_inner(template.clone());
                        // State-only commit: avoids building/retaining discarded receipts and
                        // computing per-tx log Blooms (see `trace_block_with_tracing_inspector`).
                        executor.evm_mut().db_mut().commit(outcome.inner.result_and_state.state);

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
            env,
            &mut state,
            &TracerKind::Default(opts),
            ctx,
            &mut on_result,
        )?;
    }

    trace!(traced_count = transactions.len(), "Block trace completed");
    Ok(())
}

/// Convenience wrapper collecting [`trace_block_with_sink`] output into a `Vec` for tests.
#[cfg(test)]
pub fn trace_block(
    chain_config: &ChainConfig,
    block: &Block<OpTransaction>,
    witness: &LightWitnessExecutor,
    contracts: &HashMap<B256, Bytecode>,
    opts: GethDebugTracingOptions,
    ctx: TraceExecutionContext,
) -> Result<Vec<TraceResult>, TraceError> {
    let mut results = Vec::with_capacity(block.transactions.len());
    trace_block_with_sink(chain_config, block, witness, contracts, opts, ctx, |r| {
        results.push(r);
        Ok(())
    })?;
    Ok(results)
}

/// Traces a single transaction execution using LightWitness under `ctx`.
///
/// Uses a **single executor** for pre-execution changes, preceding transactions,
/// and the target transaction to preserve the DynamicGasCost bucket cache,
/// matching the validator's single-executor behaviour.
#[instrument(skip_all, name = "trace_tx", fields(block_number = block.header.number, tx_index))]
#[allow(clippy::too_many_arguments)]
pub fn trace_transaction(
    chain_config: &ChainConfig,
    block: &Block<OpTransaction>,
    tx_index: usize,
    expected_tx_hash: B256,
    witness: &LightWitnessExecutor,
    contracts: &HashMap<B256, Bytecode>,
    opts: GethDebugTracingOptions,
    ctx: TraceExecutionContext,
) -> Result<GethTrace, TraceError> {
    ctx.check_runtime()?;
    let (env, db) = TracingEnv::new(chain_config, block, witness, contracts)?;
    let transactions = env.transactions;
    verify_target_tx(transactions, tx_index, expected_tx_hash)?;

    let target_tx = &transactions[tx_index];
    let tx_hash = target_tx.inner.tx_hash();
    trace!(%tx_hash, "Starting transaction trace");

    let cache_db = CacheDB::new(&db);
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
                    env,
                    &mut state,
                    tx_index,
                    &builtin_tracer_kind(*builtin, tracer_config)?,
                    ctx,
                ),

                GethDebugBuiltInTracerType::FourByteTracer => {
                    let guard = GuardInspector::new(FourByteInspector::default(), ctx, None, false);
                    let mut executor = env.start_executor(&mut state, guard)?;
                    replay_preceding_txs(&mut executor, transactions, tx_index)?;

                    let _ = run_guarded_tx!(executor, recovered_target, tx_index, tx_hash);
                    let frame = executor.inspector().build_with(|inspector, _| {
                        Ok::<_, TraceAbort>(FourByteFrame::from(inspector))
                    })?;
                    Ok(frame.into())
                }

                GethDebugBuiltInTracerType::MuxTracer => {
                    let guard =
                        GuardInspector::new(mux_inspector(tracer_config)?, ctx, None, false);
                    let mut executor = env.start_executor(&mut state, guard)?;
                    replay_preceding_txs(&mut executor, transactions, tx_index)?;

                    let outcome = run_guarded_tx!(executor, recovered_target, tx_index, tx_hash);
                    let frame = {
                        let db = executor.evm().db();
                        executor.inspector().build_with(|inspector, ctx| {
                            inspector.build_mux_frame(
                                &outcome.inner.result_and_state,
                                db,
                                info,
                                ctx,
                            )
                        })
                    }?;
                    Ok(frame.into())
                }
            },

            GethDebugTracerType::JsTracer(_) => {
                Err(request_error("Unsupported tracer", "jsTracer"))
            }
        };
    }

    trace_tx_with_tracing_inspector(env, &mut state, tx_index, &TracerKind::Default(opts), ctx)
}

// Public API - Parity-style Tracing
/// Computes Parity-style traces for all transactions in a block under `ctx`, streaming each
/// [`LocalizedTransactionTrace`] directly to `on_trace`.
#[instrument(skip_all, name = "parity_trace_block_light", fields(block_number = block.header.number))]
pub fn parity_trace_block_with_sink<F>(
    chain_config: &ChainConfig,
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
    let (env, db) = TracingEnv::new(chain_config, block, witness, contracts)?;
    let transactions = env.transactions;

    let cache_db = CacheDB::new(&db);
    let mut state = State::builder().with_database_ref(&cache_db).build();

    let guard = GuardInspector::new(
        TracingInspector::new(TracingInspectorConfig::default_parity()),
        ctx,
        None,
        true,
    );
    let mut executor = env.start_executor(&mut state, guard)?;

    for (index, tx) in transactions.iter().enumerate() {
        let tx_hash = tx.inner.tx_hash();
        let info = tx_info_at(block, tx, index);

        let outcome = run_guarded_tx!(executor, &tx.inner.inner, index, tx_hash);
        // State-only commit: avoids building/retaining discarded receipts and computing per-tx
        // log Blooms (see `trace_block_with_tracing_inspector`).
        executor.evm_mut().db_mut().commit(outcome.inner.result_and_state.state);
        executor.inspector().build_with(|inspector, ctx| {
            build_parity_traces_with_sink(inspector.traces().nodes(), info, ctx, &mut on_trace)
        })?;
        let _ = executor
            .inspector_mut()
            .replace_inner(TracingInspector::new(TracingInspectorConfig::default_parity()));
    }

    Ok(())
}

/// Convenience wrapper collecting [`parity_trace_block_with_sink`] output into a `Vec` for tests.
#[cfg(test)]
pub fn parity_trace_block(
    chain_config: &ChainConfig,
    block: &Block<OpTransaction>,
    witness: &LightWitnessExecutor,
    contracts: &HashMap<B256, Bytecode>,
    ctx: TraceExecutionContext,
) -> Result<Vec<LocalizedTransactionTrace>, TraceError> {
    let mut all_traces = Vec::new();
    parity_trace_block_with_sink(chain_config, block, witness, contracts, ctx, |t| {
        all_traces.push(t);
        Ok(())
    })?;
    Ok(all_traces)
}

/// Traces a single transaction with Parity-style tracing using LightWitness under `ctx`.
#[instrument(skip_all, name = "parity_trace_tx_light", fields(block_number = block.header.number, tx_index))]
pub fn parity_trace_transaction(
    chain_config: &ChainConfig,
    block: &Block<OpTransaction>,
    tx_index: usize,
    expected_tx_hash: B256,
    witness: &LightWitnessExecutor,
    contracts: &HashMap<B256, Bytecode>,
    ctx: TraceExecutionContext,
) -> Result<Vec<LocalizedTransactionTrace>, TraceError> {
    ctx.check_runtime()?;
    let (env, db) = TracingEnv::new(chain_config, block, witness, contracts)?;
    let transactions = env.transactions;
    verify_target_tx(transactions, tx_index, expected_tx_hash)?;

    let cache_db = CacheDB::new(&db);
    let mut state = State::builder().with_database_ref(&cache_db).build();

    let guard = GuardInspector::new(
        TracingInspector::new(TracingInspectorConfig::default_parity()),
        ctx,
        None,
        false,
    );
    let mut executor = env.start_executor(&mut state, guard)?;
    replay_preceding_txs(&mut executor, transactions, tx_index)?;

    let target_tx = &transactions[tx_index];
    let info = tx_info_at(block, target_tx, tx_index);

    let _ = run_guarded_tx!(executor, &target_tx.inner.inner, tx_index, target_tx.inner.tx_hash());
    executor
        .inspector()
        .build_with(|inspector, ctx| build_parity_traces(inspector.traces().nodes(), info, ctx))
}

#[cfg(test)]
pub(crate) mod tests {
    mod keyless;

    use alloy_rpc_types_trace::geth::pre_state::PreStateFrame;
    use revm::DatabaseRef;

    use super::*;

    fn default_ctx() -> TraceExecutionContext {
        TraceExecutionContext::new(TraceLimits::default())
    }

    pub(crate) fn call_tracer() -> GethDebugTracingOptions {
        GethDebugTracingOptions {
            tracer: Some(GethDebugTracerType::BuiltInTracer(
                GethDebugBuiltInTracerType::CallTracer,
            )),
            ..Default::default()
        }
    }

    #[test]
    fn test_noop_tracer() {
        let opts = GethDebugTracingOptions {
            tracer: Some(GethDebugTracerType::BuiltInTracer(
                GethDebugBuiltInTracerType::NoopTracer,
            )),
            ..Default::default()
        };
        assert!(opts.tracer.is_some());
    }

    #[test]
    fn test_call_tracer_config() {
        let opts = GethDebugTracingOptions {
            tracer: Some(GethDebugTracerType::BuiltInTracer(
                GethDebugBuiltInTracerType::CallTracer,
            )),
            ..Default::default()
        };
        let config = opts.tracer_config.clone().into_call_config();
        assert!(config.is_ok());
    }

    #[test]
    fn test_prestate_tracer_config() {
        let opts = GethDebugTracingOptions {
            tracer: Some(GethDebugTracerType::BuiltInTracer(
                GethDebugBuiltInTracerType::PreStateTracer,
            )),
            ..Default::default()
        };
        let config = opts.tracer_config.clone().into_pre_state_config();
        assert!(config.is_ok());
    }

    #[test]
    fn test_fourbye_tracer() {
        let opts = GethDebugTracingOptions {
            tracer: Some(GethDebugTracerType::BuiltInTracer(
                GethDebugBuiltInTracerType::FourByteTracer,
            )),
            ..Default::default()
        };
        assert!(opts.tracer.is_some());
    }

    #[test]
    fn test_flat_call_tracer_config() {
        let opts = GethDebugTracingOptions {
            tracer: Some(GethDebugTracerType::BuiltInTracer(
                GethDebugBuiltInTracerType::FlatCallTracer,
            )),
            ..Default::default()
        };
        let config = opts.tracer_config.clone().into_flat_call_config();
        assert!(config.is_ok());
    }

    #[test]
    fn test_js_tracer() {
        let opts = GethDebugTracingOptions {
            tracer: Some(GethDebugTracerType::JsTracer(
                "{ result: function() { return {}; } }".to_string(),
            )),
            ..Default::default()
        };
        assert!(matches!(opts.tracer, Some(GethDebugTracerType::JsTracer(_))));
    }

    #[test]
    fn test_default_struct_logger() {
        let opts = GethDebugTracingOptions::default();
        assert!(opts.tracer.is_none());
        let _config = TracingInspectorConfig::from_geth_config(&opts.config);
    }

    /// The error discriminant the RPC layer keys cache hygiene off: a replay failure
    /// (here: every bytecode missing from the contracts map) aborts the block trace with
    /// [`TraceError::Data`] instead of returning `Ok` full of `TraceResult::Error`
    /// entries, while an unparsable mux config over healthy data is
    /// [`TraceError::Request`].
    #[test]
    fn trace_block_discriminates_data_and_request_errors() {
        use stateless_test_utils::fixtures::TestFixtures;

        use crate::data_provider::{BlockData, test_support::fixture_block_data};

        let chain_config = TestFixtures::synthetic_shared().load_chain_config().expect("genesis");
        let BlockData { block, witness, contracts } = fixture_block_data();

        let err = trace_block(
            &chain_config,
            &block,
            &witness,
            &HashMap::default(),
            GethDebugTracingOptions::default(),
            default_ctx(),
        )
        .expect_err("missing bytecode must fail the replay");
        assert!(matches!(err, TraceError::Data(_)), "got: {err:?}");

        let opts = GethDebugTracingOptions {
            tracer: Some(GethDebugTracerType::BuiltInTracer(GethDebugBuiltInTracerType::MuxTracer)),
            tracer_config: GethDebugTracerConfig(serde_json::json!({"bogusTracer": {}})),
            ..Default::default()
        };
        let err = trace_block(&chain_config, &block, &witness, &contracts, opts, default_ctx())
            .expect_err("an unparsable mux config must be rejected");
        assert!(matches!(err, TraceError::Request(_)), "got: {err:?}");
    }

    /// `trace_transaction` replays the preceding transactions under a recording-free
    /// inspector and only then installs the real tracer, while `trace_block` keeps the tracer
    /// installed throughout. The frame for transaction `k` must come out byte-identical either
    /// way, for every transaction of every fixture block and on every inspector-based path —
    /// the preceding replay may not leave anything behind in the executor that the recording
    /// inspector would have shaped differently.
    #[test]
    fn single_transaction_trace_is_byte_identical_to_its_block_trace_frame() {
        use stateless_test_utils::fixtures::TestFixtures;

        let fixtures = TestFixtures::synthetic_shared();
        let chain_config = fixtures.load_chain_config().expect("genesis");
        let contracts: HashMap<B256, Bytecode> =
            fixtures.contracts.iter().map(|(hash, code)| (*hash, code.clone())).collect();

        let builtin = |tracer| GethDebugTracingOptions {
            tracer: Some(GethDebugTracerType::BuiltInTracer(tracer)),
            ..Default::default()
        };
        let geth_options = [
            // The bare default is the struct logger.
            GethDebugTracingOptions::default(),
            builtin(GethDebugBuiltInTracerType::CallTracer),
            builtin(GethDebugBuiltInTracerType::PreStateTracer),
            builtin(GethDebugBuiltInTracerType::FlatCallTracer),
        ];

        let mut compared = 0usize;
        let mut multi_tx_blocks = 0usize;
        for (number, hash) in fixtures.paired_blocks() {
            let block = &fixtures.blocks[&hash];
            let witness =
                LightWitnessExecutor::from(LightWitness::from(&fixtures.salt_witnesses[&hash]));
            multi_tx_blocks += (block.transactions.len() > 1) as usize;
            let txs = block.transactions.as_transactions().unwrap();

            for opts in &geth_options {
                let traces = trace_block(
                    &chain_config,
                    block,
                    &witness,
                    &contracts,
                    opts.clone(),
                    default_ctx(),
                )
                .unwrap_or_else(|e| panic!("block {number}: trace_block: {e:?}"));
                for (index, entry) in traces.iter().enumerate() {
                    let TraceResult::Success { result, .. } = entry else {
                        panic!("block {number} tx {index}: block trace failed: {entry:?}");
                    };
                    let single = trace_transaction(
                        &chain_config,
                        block,
                        index,
                        txs[index].inner.tx_hash(),
                        &witness,
                        &contracts,
                        opts.clone(),
                        default_ctx(),
                    )
                    .unwrap_or_else(|e| panic!("block {number} tx {index}: {e:?}"));
                    assert_eq!(
                        serde_json::to_string(&single).unwrap(),
                        serde_json::to_string(result).unwrap(),
                        "block {number} tx {index}: tracer {:?}",
                        opts.tracer
                    );
                    compared += 1;
                }
            }

            // The Parity path replays its preceding transactions the same way.
            let block_parity =
                parity_trace_block(&chain_config, block, &witness, &contracts, default_ctx())
                    .unwrap_or_else(|e| panic!("block {number}: parity_trace_block: {e:?}"));
            for (index, tx) in txs.iter().enumerate() {
                let single = parity_trace_transaction(
                    &chain_config,
                    block,
                    index,
                    tx.inner.tx_hash(),
                    &witness,
                    &contracts,
                    default_ctx(),
                )
                .unwrap_or_else(|e| panic!("block {number} tx {index}: parity: {e:?}"));
                let from_block: Vec<_> = block_parity
                    .iter()
                    .filter(|trace| trace.transaction_position == Some(index as u64))
                    .collect();
                assert_eq!(
                    serde_json::to_string(&single.iter().collect::<Vec<_>>()).unwrap(),
                    serde_json::to_string(&from_block).unwrap(),
                    "block {number} tx {index}: parity"
                );
                compared += 1;
            }
        }

        // Vacuity guard: the comparison must reach transactions that have predecessors.
        assert!(multi_tx_blocks > 0, "no fixture block carries more than one transaction");
        assert!(compared > 0, "nothing was compared");
    }

    /// Defense in depth behind the RPC boundary gate: a type-malformed `tracerConfig` on
    /// a config-reading builtin is rejected with [`TraceError::Request`] by the executor
    /// itself — on both the block and the single-transaction paths — never silently
    /// traced with default settings, while a well-formed config still traces. (The RPC
    /// layer's own `-32602` rejection is pinned by
    /// `invalid_tracer_config_maps_to_invalid_params` in `rpc_service`.)
    #[test]
    fn malformed_tracer_config_is_rejected_not_defaulted() {
        use stateless_test_utils::fixtures::TestFixtures;

        use crate::data_provider::{BlockData, test_support::fixture_block_data};

        let chain_config = TestFixtures::synthetic_shared().load_chain_config().expect("genesis");
        let BlockData { block, witness, contracts } = fixture_block_data();
        let tx0 = block.transactions.as_transactions().unwrap()[0].inner.tx_hash();

        let malformed = [
            (GethDebugBuiltInTracerType::CallTracer, serde_json::json!({"onlyTopCall": "yes"})),
            (GethDebugBuiltInTracerType::PreStateTracer, serde_json::json!({"diffMode": "yes"})),
            (
                GethDebugBuiltInTracerType::FlatCallTracer,
                serde_json::json!({"convertParityErrors": "yes"}),
            ),
            (GethDebugBuiltInTracerType::MuxTracer, serde_json::json!({"notATracer": {}})),
        ];
        for (tracer, config) in malformed {
            let opts = GethDebugTracingOptions {
                tracer: Some(GethDebugTracerType::BuiltInTracer(tracer)),
                tracer_config: GethDebugTracerConfig(config),
                ..Default::default()
            };

            let err = trace_block(
                &chain_config,
                &block,
                &witness,
                &contracts,
                opts.clone(),
                default_ctx(),
            )
            .expect_err("malformed config must fail the block trace");
            assert!(
                matches!(&err, TraceError::Request(msg) if msg.contains("tracerConfig")),
                "got: {err:?}"
            );

            let err = trace_transaction(
                &chain_config,
                &block,
                0,
                tx0,
                &witness,
                &contracts,
                opts,
                default_ctx(),
            )
            .expect_err("malformed config must fail the tx trace");
            assert!(
                matches!(&err, TraceError::Request(msg) if msg.contains("tracerConfig")),
                "got: {err:?}"
            );
        }

        // JS tracers are rejected as unsupported on both entry points.
        let js = GethDebugTracingOptions {
            tracer: Some(GethDebugTracerType::JsTracer("{}".into())),
            ..Default::default()
        };
        assert!(matches!(
            trace_block(&chain_config, &block, &witness, &contracts, js.clone(), default_ctx()),
            Err(TraceError::Request(m)) if m.contains("Unsupported tracer")
        ));
        assert!(matches!(
            trace_transaction(
                &chain_config,
                &block,
                0,
                tx0,
                &witness,
                &contracts,
                js,
                default_ctx()
            ),
            Err(TraceError::Request(m)) if m.contains("Unsupported tracer")
        ));

        // Control: a well-formed config on the same inputs still traces.
        let opts = GethDebugTracingOptions {
            tracer: Some(GethDebugTracerType::BuiltInTracer(
                GethDebugBuiltInTracerType::CallTracer,
            )),
            tracer_config: GethDebugTracerConfig(serde_json::json!({"onlyTopCall": true})),
            ..Default::default()
        };
        trace_block(&chain_config, &block, &witness, &contracts, opts, default_ctx())
            .expect("a well-formed config must trace");
    }

    fn counted_loop(prelude: &[u8], count: u32, body: &[u8]) -> Bytecode {
        let mut code = prelude.to_vec();
        code.push(0x63);
        code.extend_from_slice(&count.to_be_bytes());
        let loop_pc = code.len() as u8;
        code.extend_from_slice(&[0x5b, 0x80, 0x15, 0x60, 0x00, 0x57]);
        let done_patch = code.len() - 2;
        code.extend_from_slice(body);
        code.extend_from_slice(&[0x60, 0x01, 0x90, 0x03, 0x60, loop_pc, 0x56]);
        code[done_patch] = code.len() as u8;
        code.extend_from_slice(&[0x5b, 0x00]);
        Bytecode::new_raw(alloy_primitives::Bytes::from(code))
    }

    pub(crate) fn wide_calls_bytecode(n: u32) -> Bytecode {
        counted_loop(
            &[
                0x60, 0x00, 0x35, 0x61, 0xde, 0xad, 0x14, 0x15, 0x60, 0x0c, 0x57, 0x00, 0x5b, 0x61,
                0xde, 0xad, 0x60, 0x00, 0x52,
            ],
            n,
            &[0x60, 0x00, 0x60, 0x00, 0x60, 0x20, 0x60, 0x00, 0x30, 0x61, 0xff, 0xff, 0xfa, 0x50],
        )
    }

    fn many_logs_bytecode(n: u32) -> Bytecode {
        counted_loop(&[], n, &[0x60, 0x00, 0x60, 0x00, 0xa0])
    }

    pub(crate) fn cheap_loop_bytecode(n: u32) -> Bytecode {
        counted_loop(&[], n, &[])
    }

    pub(crate) fn synthetic_block_with_bytecode(
        bytecode: Bytecode,
        gas_limit: u64,
    ) -> (ChainConfig, crate::data_provider::BlockData) {
        use alloy_primitives::{Bytes, Sealed, TxKind, U256};
        use op_alloy_consensus::{OpTxEnvelope, TxDeposit};

        let chain_config = stateless_test_utils::fixtures::TestFixtures::synthetic_shared()
            .load_chain_config()
            .expect("genesis");
        let mut data = crate::data_provider::test_support::fixture_block_data();
        let BlockTransactions::Full(ref txs) = data.block.transactions else { unreachable!() };
        let db = WitnessDatabase {
            header: &data.block.header.inner,
            witness: &data.witness,
            contracts: &data.contracts,
        };
        let (idx, target, code_hash) = txs
            .iter()
            .enumerate()
            .find_map(|(i, tx)| {
                let to = tx.inner.to()?;
                let acct = db.basic_ref(to).ok().flatten()?;
                acct.code.is_some().then_some((i, to, acct.code_hash))
            })
            .expect("fixture block must contain a contract call");
        data.contracts.insert(code_hash, bytecode);

        let BlockTransactions::Full(ref mut txs) = data.block.transactions else { unreachable!() };
        let mut tx = txs[idx].clone();
        let sender = tx.inner.inner.signer();
        let deposit = TxDeposit {
            source_hash: B256::from([0x11; 32]),
            from: sender,
            to: TxKind::Call(target),
            mint: 0,
            value: U256::ZERO,
            gas_limit,
            is_system_transaction: false,
            input: Bytes::new(),
        };
        tx.inner.inner = alloy_consensus::transaction::Recovered::new_unchecked(
            OpTxEnvelope::Deposit(Sealed::new_unchecked(deposit, tx.inner.tx_hash())),
            sender,
        );
        txs.truncate(idx + 1);
        txs[idx] = tx;
        data.block.header.inner.gas_limit =
            data.block.header.inner.gas_limit.max(gas_limit.saturating_mul(2));
        (chain_config, data)
    }

    fn replicated_synthetic(
        bytecode: Bytecode,
        copies: usize,
    ) -> (ChainConfig, crate::data_provider::BlockData) {
        use alloy_primitives::Sealed;
        use op_alloy_consensus::{OpTxEnvelope, TxDeposit};

        let (chain_config, mut data) = synthetic_block_with_bytecode(bytecode, 5_000_000);
        let BlockTransactions::Full(ref mut txs) = data.block.transactions else { unreachable!() };
        let tmpl = txs.last().unwrap().clone();
        let sender = tmpl.inner.inner.signer();
        let OpTxEnvelope::Deposit(ref sealed) = *tmpl.inner.inner.inner() else { unreachable!() };
        for i in 1..copies {
            let dep = TxDeposit {
                source_hash: B256::from([(0x20 + i) as u8; 32]),
                ..sealed.inner().clone()
            };
            let mut cloned = tmpl.clone();
            cloned.inner.inner = alloy_consensus::transaction::Recovered::new_unchecked(
                OpTxEnvelope::Deposit(Sealed::new_unchecked(
                    dep,
                    B256::from([(0x80 + i) as u8; 32]),
                )),
                sender,
            );
            cloned.transaction_index = Some(txs.len() as u64);
            txs.push(cloned);
        }
        data.block.header.inner.gas_limit =
            data.block.header.inner.gas_limit.saturating_mul(copies as u64 + 1);
        (chain_config, data)
    }

    /// GuardInspector enforces per-tx frame/log caps (resetting across multi-tx blocks),
    /// per-request struct-log byte budgets, and wall-clock timeouts across Geth and Parity paths.
    #[test]
    fn guard_bounds_enforced_across_tracers_and_multi_tx_blocks() {
        use std::time::Duration;

        let (s_wide, b_wide) = synthetic_block_with_bytecode(wide_calls_bytecode(250), 5_000_000);
        let (s_logs, b_logs) = synthetic_block_with_bytecode(many_logs_bytecode(150), 5_000_000);
        let (s_rep_c, b_rep_c) = replicated_synthetic(wide_calls_bytecode(2), 10);
        let (s_rep_l, b_rep_l) = replicated_synthetic(many_logs_bytecode(3), 10);
        let (s_loop, b_loop) =
            synthetic_block_with_bytecode(cheap_loop_bytecode(25_000), 10_000_000);
        let (s_long, b_long) =
            synthetic_block_with_bytecode(cheap_loop_bytecode(50_000_000), 10_000_000_000);

        let frames = |n| TraceLimits { max_call_frames: n, ..TraceLimits::default() };
        let logs = |n| TraceLimits { max_logs: n, ..TraceLimits::default() };
        let budget = TraceLimits { max_struct_log_bytes: 16 * 1024, ..TraceLimits::default() };
        let timeout = Duration::from_millis(30);
        let call_logs = GethDebugTracingOptions {
            tracer_config: GethDebugTracerConfig(serde_json::json!({"withLog": true})),
            ..call_tracer()
        };
        let no_stack = GethDebugTracingOptions {
            config: GethDefaultTracingOptions { disable_stack: Some(true), ..Default::default() },
            ..Default::default()
        };
        let blk = |s: &ChainConfig, d: &crate::data_provider::BlockData, o, lim| {
            let ctx = TraceExecutionContext::new(lim);
            match o {
                Some(o) => trace_block(s, &d.block, &d.witness, &d.contracts, o, ctx).map(drop),
                None => parity_trace_block(s, &d.block, &d.witness, &d.contracts, ctx).map(drop),
            }
        };
        let tx = |s: &ChainConfig, d: &crate::data_provider::BlockData, o, lim| {
            let i = d.block.transactions.len() - 1;
            let h = d.block.transactions.as_transactions().unwrap()[i].inner.tx_hash();
            let ctx = TraceExecutionContext::new(lim);
            match o {
                Some(o) => {
                    trace_transaction(s, &d.block, i, h, &d.witness, &d.contracts, o, ctx).map(drop)
                }
                None => parity_trace_transaction(s, &d.block, i, h, &d.witness, &d.contracts, ctx)
                    .map(drop),
            }
        };
        let check = |res: Result<(), TraceError>, want: Option<TraceAbort>| match (res, want) {
            (Ok(()), None) => {}
            (Err(TraceError::Aborted(got)), Some(exp)) if got == exp => {}
            (got, want) => panic!("expected {want:?}, got {got:?}"),
        };

        // Call-frame caps (block + tx, Geth + Parity) and per-tx reset across 10-tx block.
        let cf50 = Some(TraceAbort::CallFrameLimit { limit: 50 });
        check(tx(&s_wide, &b_wide, Some(call_tracer()), frames(300)), None);
        check(blk(&s_wide, &b_wide, Some(call_tracer()), frames(50)), cf50.clone());
        check(tx(&s_wide, &b_wide, Some(call_tracer()), frames(50)), cf50.clone());
        check(blk(&s_wide, &b_wide, None, frames(50)), cf50.clone());
        check(tx(&s_wide, &b_wide, None, frames(50)), cf50);
        check(blk(&s_rep_c, &b_rep_c, Some(call_tracer()), frames(5)), None);
        check(blk(&s_rep_c, &b_rep_c, None, frames(5)), None);
        check(
            blk(&s_rep_c, &b_rep_c, Some(call_tracer()), frames(2)),
            Some(TraceAbort::CallFrameLimit { limit: 2 }),
        );

        // Log caps (block + tx, Geth + default + Parity) and per-tx reset.
        let lg40 = Some(TraceAbort::LogLimit { limit: 40 });
        check(tx(&s_logs, &b_logs, Some(call_logs.clone()), logs(300)), None);
        check(tx(&s_logs, &b_logs, Some(call_logs.clone()), logs(40)), lg40.clone());
        check(blk(&s_logs, &b_logs, Some(Default::default()), logs(40)), lg40.clone());
        check(tx(&s_logs, &b_logs, None, logs(40)), lg40);
        check(blk(&s_rep_l, &b_rep_l, Some(call_logs.clone()), logs(5)), None);
        check(
            blk(&s_rep_l, &b_rep_l, Some(call_logs), logs(2)),
            Some(TraceAbort::LogLimit { limit: 2 }),
        );

        // Struct-log byte budget (default + stack-disabled) and wall-clock timeout.
        let sb = Some(TraceAbort::StructLogBudget { limit: 16 * 1024 });
        check(tx(&s_loop, &b_loop, Some(Default::default()), budget), sb.clone());
        check(tx(&s_loop, &b_loop, Some(no_stack), budget), sb);
        let tlim = TraceLimits { timeout, ..TraceLimits::default() };
        check(
            tx(&s_long, &b_long, Some(call_tracer()), tlim),
            Some(TraceAbort::Timeout { timeout }),
        );
    }

    /// Dropping a `TracePool::run` future cancels execution while retaining permits until exit,
    /// and panicking workers surface as `TraceError::Panic` without leaking permits.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn trace_pool_cancels_retains_permits_and_catches_panics() {
        use std::{
            sync::{Arc, mpsc},
            time::Duration,
        };

        let (spec, data) =
            synthetic_block_with_bytecode(cheap_loop_bytecode(100_000_000), 10_000_000_000);
        let idx = data.block.transactions.len() - 1;
        let hash = data.block.transactions.as_transactions().unwrap()[idx].inner.tx_hash();
        let pool = TracePool::new(1, TraceLimits::default()).unwrap();
        let held = Arc::new(());
        let (entered_tx, entered_rx) = tokio::sync::oneshot::channel();
        let (traced_tx, traced_rx) = tokio::sync::oneshot::channel();
        let (release_tx, release_rx) = mpsc::channel::<()>();

        let h = tokio::spawn({
            let (pool, held) = (pool.clone(), Arc::clone(&held));
            async move {
                pool.run(held, None, move |ctx| {
                    let _ = entered_tx.send(());
                    let res = trace_transaction(
                        &spec,
                        &data.block,
                        idx,
                        hash,
                        &data.witness,
                        &data.contracts,
                        call_tracer(),
                        ctx,
                    );
                    let _ = traced_tx.send(res.map(drop));
                    let _ = release_rx.recv();
                    Ok(())
                })
                .await
            }
        });
        entered_rx.await.unwrap();
        assert_eq!(pool.available_permits(), 0);
        h.abort();
        let _ = h.await;
        assert!(matches!(
            tokio::time::timeout(Duration::from_secs(5), traced_rx).await.unwrap().unwrap(),
            Err(TraceError::Aborted(TraceAbort::Cancelled))
        ));
        assert_eq!((pool.available_permits(), Arc::strong_count(&held)), (0, 2));

        release_tx.send(()).unwrap();
        tokio::time::timeout(Duration::from_secs(5), pool.wait_idle()).await.unwrap();
        assert_eq!(Arc::strong_count(&held), 1);

        let err =
            pool.run((), None, |_| -> Result<(), TraceError> { panic!("boom") }).await.unwrap_err();
        assert!(matches!(err, TraceError::Panic(ref m) if m.contains("boom")));
        tokio::time::timeout(Duration::from_secs(5), pool.wait_idle()).await.unwrap();
    }

    /// Streaming block traces match `Vec` output across all tracers, abort mid-block when
    /// `max_response_size` is hit, verify `expected_tx_hash`, and match standalone
    /// `prestateTracer` (`diffMode: true`, with and without `disableCode`) against `muxTracer`.
    #[test]
    fn streaming_block_traces_tx_hash_check_and_prestate_diff_parity() {
        use crate::raw_json::{BoundedJsonArrayWriter, RawJsonError};

        let spec = stateless_test_utils::fixtures::TestFixtures::synthetic_shared()
            .load_chain_config()
            .expect("genesis");
        let d = crate::data_provider::test_support::fixture_block_data();
        let builtin = |t| GethDebugTracingOptions {
            tracer: Some(GethDebugTracerType::BuiltInTracer(t)),
            ..Default::default()
        };
        let mux = GethDebugTracingOptions {
            tracer_config: GethDebugTracerConfig(
                serde_json::json!({"callTracer": {}, "4byteTracer": null}),
            ),
            ..builtin(GethDebugBuiltInTracerType::MuxTracer)
        };
        let stream_geth = |s: &ChainConfig, d: &crate::data_provider::BlockData, opts, cap| {
            let (mut emitted, mut w) =
                (0, BoundedJsonArrayWriter::new(cap, || Ok::<(), TraceAbort>(())).unwrap());
            let res = trace_block_with_sink(
                s,
                &d.block,
                &d.witness,
                &d.contracts,
                opts,
                default_ctx(),
                |e| {
                    w.push(&e).map_err(|err| match err {
                        RawJsonError::Aborted(a) => TraceError::Aborted(a),
                        RawJsonError::TooLarge { limit } => TraceError::ResponseTooLarge { limit },
                        other => TraceError::Request(other.to_string()),
                    })?;
                    emitted += 1;
                    Ok(())
                },
            );
            (res.and_then(|()| w.finish().map_err(|e| TraceError::Request(e.to_string()))), emitted)
        };
        for opts in [
            GethDebugTracingOptions::default(),
            call_tracer(),
            builtin(GethDebugBuiltInTracerType::PreStateTracer),
            builtin(GethDebugBuiltInTracerType::FlatCallTracer),
            builtin(GethDebugBuiltInTracerType::FourByteTracer),
            builtin(GethDebugBuiltInTracerType::NoopTracer),
            mux,
        ] {
            let exp = serde_json::to_string(
                &trace_block(
                    &spec,
                    &d.block,
                    &d.witness,
                    &d.contracts,
                    opts.clone(),
                    default_ctx(),
                )
                .unwrap(),
            )
            .unwrap();
            let (streamed, _) = stream_geth(&spec, &d, opts, exp.len());
            assert_eq!(
                serde_json::from_str::<serde_json::Value>(streamed.unwrap().as_str()).unwrap(),
                serde_json::from_str::<serde_json::Value>(&exp).unwrap()
            );
        }
        let exp_p = serde_json::to_string(
            &parity_trace_block(&spec, &d.block, &d.witness, &d.contracts, default_ctx()).unwrap(),
        )
        .unwrap();
        let mut wp = BoundedJsonArrayWriter::new(exp_p.len(), || Ok::<(), TraceAbort>(())).unwrap();
        parity_trace_block_with_sink(
            &spec,
            &d.block,
            &d.witness,
            &d.contracts,
            default_ctx(),
            |t| wp.push(&t).map_err(|err| TraceError::Request(err.to_string())),
        )
        .unwrap();
        assert_eq!(wp.finish().unwrap().as_str(), exp_p);

        // Mid-block size-limit abort stops before tracing remaining txs.
        let (ms, md) = replicated_synthetic(wide_calls_bytecode(4), 6);
        let full = serde_json::to_string(
            &trace_block(&ms, &md.block, &md.witness, &md.contracts, call_tracer(), default_ctx())
                .unwrap(),
        )
        .unwrap()
        .len();
        let (res, emitted) = stream_geth(&ms, &md, call_tracer(), full / 3);
        assert!(
            matches!(res, Err(TraceError::ResponseTooLarge { .. })) &&
                emitted < md.block.transactions.len()
        );

        // Mismatched tx hash rejected by both single-tx tracers.
        let wrong = B256::from([0xee; 32]);
        let r1 = trace_transaction(
            &spec,
            &d.block,
            0,
            wrong,
            &d.witness,
            &d.contracts,
            call_tracer(),
            default_ctx(),
        );
        let r2 = parity_trace_transaction(
            &spec,
            &d.block,
            0,
            wrong,
            &d.witness,
            &d.contracts,
            default_ctx(),
        );
        assert!(matches!(r1, Err(TraceError::Request(m)) if m.contains("hash mismatch")));
        assert!(matches!(r2, Err(TraceError::Request(m)) if m.contains("hash mismatch")));

        // Standalone prestateTracer (diffMode: true) matches muxTracer's prestateTracer output
        // byte-for-byte and honors `disableCode: true` across every tx in the fixture block.
        for cfg in [
            serde_json::json!({"diffMode": true}),
            serde_json::json!({"diffMode": true, "disableCode": true}),
        ] {
            let standalone_opts = GethDebugTracingOptions {
                tracer_config: GethDebugTracerConfig(cfg.clone()),
                ..builtin(GethDebugBuiltInTracerType::PreStateTracer)
            };
            let mux_opts = GethDebugTracingOptions {
                tracer_config: GethDebugTracerConfig(serde_json::json!({"prestateTracer": cfg})),
                ..builtin(GethDebugBuiltInTracerType::MuxTracer)
            };
            let standalone = trace_block(
                &spec,
                &d.block,
                &d.witness,
                &d.contracts,
                standalone_opts,
                default_ctx(),
            )
            .unwrap();
            let muxed =
                trace_block(&spec, &d.block, &d.witness, &d.contracts, mux_opts, default_ctx())
                    .unwrap();
            assert_eq!(standalone.len(), muxed.len());
            let disable_code = cfg.get("disableCode").and_then(|v| v.as_bool()).unwrap_or(false);
            for (s_res, m_res) in standalone.into_iter().zip(muxed) {
                let TraceResult::Success { result: GethTrace::PreStateTracer(s_frame), .. } = s_res
                else {
                    panic!("expected standalone PreStateFrame");
                };
                let TraceResult::Success { result: GethTrace::MuxTracer(m_frame), .. } = m_res
                else {
                    panic!("expected MuxFrame");
                };
                let Some(GethTrace::PreStateTracer(m_prestate)) = m_frame.0.get(
                    &GethDebugTracerType::BuiltInTracer(GethDebugBuiltInTracerType::PreStateTracer),
                ) else {
                    panic!("expected prestateTracer inside mux frame");
                };
                assert_eq!(&s_frame, m_prestate, "standalone and mux prestate diff must match");
                if disable_code {
                    let PreStateFrame::Diff(diff) = &s_frame else {
                        panic!("expected DiffMode");
                    };
                    assert!(
                        diff.pre.values().chain(diff.post.values()).all(|acc| acc.code.is_none()),
                        "disableCode: true must omit code from all accounts"
                    );
                }
            }
        }
    }

    /// `replay_preceding_txs` must use state-only commits just like the four block-trace loops:
    /// preceding transactions advance EVM state without building discarded receipts or advancing
    /// cumulative `block_limiter` counters.
    #[test]
    fn replay_preceding_txs_skips_receipts_and_cumulative_block_limits() {
        let (chain_config, data) = replicated_synthetic(wide_calls_bytecode(2), 3);
        let (env, db) =
            TracingEnv::new(&chain_config, &data.block, &data.witness, &data.contracts).unwrap();
        let transactions = env.transactions;
        assert!(transactions.len() >= 2, "fixture must have multiple transactions");

        let cache_db = CacheDB::new(&db);
        let mut state = State::builder().with_database_ref(&cache_db).build();
        let guard = GuardInspector::new(
            TracingInspector::new(TracingInspectorConfig::default_geth()),
            default_ctx(),
            None,
            false,
        );
        let mut executor = env.start_executor(&mut state, guard).unwrap();

        let prefix_len = transactions.len() - 1;
        replay_preceding_txs(&mut executor, transactions, prefix_len).unwrap();

        assert_eq!(
            executor.block_limiter().block_gas_used,
            0,
            "state-only prefix replay must not accumulate block_limiter usage"
        );
        let (_, receipts) = executor.finish_partial();
        assert!(receipts.is_empty(), "state-only prefix replay must not build discarded receipts");
    }
}
