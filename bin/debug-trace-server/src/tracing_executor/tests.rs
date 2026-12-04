use std::{
    sync::{Arc, mpsc},
    time::{Duration, Instant},
};

use alloy_primitives::{Address, B256, Bytes, Sealed, TxKind, U256, map::HashMap};
use alloy_rpc_types_eth::BlockTransactions;
use alloy_rpc_types_trace::geth::{
    GethDebugBuiltInTracerType, GethDebugTracerConfig, GethDebugTracerType,
    GethDebugTracingOptions, GethDefaultTracingOptions, PreStateFrame, TraceResult,
};
use op_alloy_consensus::{OpTxEnvelope, TxDeposit};
use revm::{
    DatabaseRef,
    state::{Bytecode, EvmState},
};
use stateless_core::{
    chain_spec::ChainSpec,
    light_witness::{LightWitness, LightWitnessExecutor},
};
use stateless_test_utils::fixtures::TestFixtures;
use tokio::sync::oneshot;

use super::*;
use crate::data_provider::{BlockData, test_support::fixture_block_data};

fn default_ctx() -> TraceExecutionContext {
    TraceExecutionContext::new(TraceLimits::default())
}

fn builtin(tracer: GethDebugBuiltInTracerType) -> GethDebugTracingOptions {
    GethDebugTracingOptions {
        tracer: Some(GethDebugTracerType::BuiltInTracer(tracer)),
        ..Default::default()
    }
}

pub(crate) fn call_tracer() -> GethDebugTracingOptions {
    builtin(GethDebugBuiltInTracerType::CallTracer)
}

fn call_tracer_with_logs() -> GethDebugTracingOptions {
    GethDebugTracingOptions {
        tracer_config: GethDebugTracerConfig(serde_json::json!({"withLog": true})),
        ..call_tracer()
    }
}

/// Emits bytecode that runs `prelude`, then executes `body` `count` times in a decrement loop
/// (with the remaining count on top of the stack), then stops.
fn counted_loop(prelude: &[u8], count: u32, body: &[u8]) -> Bytecode {
    let mut code = prelude.to_vec();
    code.push(0x63); // PUSH4 count
    code.extend_from_slice(&count.to_be_bytes());
    let loop_pc = code.len() as u8;
    // JUMPDEST, DUP1, ISZERO, PUSH1 <done_pc>, JUMPI
    code.extend_from_slice(&[0x5b, 0x80, 0x15, 0x60, 0x00, 0x57]);
    let done_patch = code.len() - 2;
    code.extend_from_slice(body);
    // PUSH1 1, SWAP1, SUB, PUSH1 loop_pc, JUMP
    code.extend_from_slice(&[0x60, 0x01, 0x90, 0x03, 0x60, loop_pc, 0x56]);
    code[done_patch] = code.len() as u8;
    code.extend_from_slice(&[0x5b, 0x00]); // JUMPDEST, STOP
    Bytecode::new_raw(Bytes::from(code))
}

/// Emits bytecode that loops `n_calls` times issuing `STATICCALL` to itself, where each child
/// sees the `0xdead` marker in calldata and returns immediately.
pub(crate) fn wide_calls_bytecode(n_calls: u32) -> Bytecode {
    let prelude = [
        0x60, 0x00, // PUSH1 0
        0x35, // CALLDATALOAD
        0x61, 0xde, 0xad, // PUSH2 0xdead
        0x14, // EQ
        0x15, // ISZERO
        0x60, 0x0c, // PUSH1 0x0c (parent entry)
        0x57, // JUMPI
        0x00, // STOP (child exits)
        0x5b, // JUMPDEST (0x0c: parent entry)
        0x61, 0xde, 0xad, // PUSH2 0xdead
        0x60, 0x00, // PUSH1 0
        0x52, // MSTORE
    ];
    // STATICCALL(gas=0xffff, addr=ADDRESS, argsOff=0, argsSize=32, retOff=0, retSize=0), POP
    let body = [0x60, 0x00, 0x60, 0x00, 0x60, 0x20, 0x60, 0x00, 0x30, 0x61, 0xff, 0xff, 0xfa, 0x50];
    counted_loop(&prelude, n_calls, &body)
}

/// Emits bytecode that loops `n_logs` times executing `LOG0(0, 0)`.
fn many_logs_bytecode(n_logs: u32) -> Bytecode {
    counted_loop(&[], n_logs, &[0x60, 0x00, 0x60, 0x00, 0xa0])
}

/// Emits bytecode that runs `iterations` rounds of a tight decrement loop.
pub(crate) fn cheap_loop_bytecode(iterations: u32) -> Bytecode {
    counted_loop(&[], iterations, &[])
}

/// Emits bytecode that recursively `STATICCALL`s itself `depth` levels deep.
///
/// Recursive invocations pass `0xBEEF_0000 | remaining` in calldata word 0; the root call
/// starts from `depth` regardless of external calldata.
fn deep_calls_bytecode(depth: u16) -> Bytecode {
    let mut code = Vec::new();
    // Check whether (CALLDATALOAD(0) >> 16) == 0xBEEF
    code.extend_from_slice(&[
        0x60, 0x00, // PUSH1 0
        0x35, // CALLDATALOAD
        0x80, // DUP1
        0x60, 0x10, // PUSH1 16
        0x1c, // SHR
        0x61, 0xbe, 0xef, // PUSH2 0xbeef
        0x14, // EQ
    ]);
    let is_child_patch = code.len() + 1;
    code.extend_from_slice(&[0x60, 0x00, 0x57]); // PUSH1 <child_pc>, JUMPI
    // Root path: drop calldata word, push initial `depth`, jump to recurse
    code.extend_from_slice(&[
        0x50, // POP
        0x61,
        (depth >> 8) as u8,
        depth as u8, // PUSH2 depth
    ]);
    let to_recurse_patch = code.len() + 1;
    code.extend_from_slice(&[0x60, 0x00, 0x56]); // PUSH1 <recurse_pc>, JUMP
    // Child path: mask lower 16 bits of calldata word
    let child_pc = code.len() as u8;
    code[is_child_patch] = child_pc;
    code.extend_from_slice(&[
        0x5b, // JUMPDEST (child_pc)
        0x61, 0xff, 0xff, // PUSH2 0xffff
        0x16, // AND
    ]);
    // Common recurse path: stack has [remaining]
    let recurse_pc = code.len() as u8;
    code[to_recurse_patch] = recurse_pc;
    code.extend_from_slice(&[
        0x5b, // JUMPDEST (recurse_pc)
        0x80, // DUP1
        0x15, // ISZERO
    ]);
    let done_patch = code.len() + 1;
    code.extend_from_slice(&[0x60, 0x00, 0x57]); // PUSH1 <done_pc>, JUMPI
    // remaining - 1 | 0xBEEF_0000 -> MSTORE(0)
    code.extend_from_slice(&[
        0x60, 0x01, // PUSH1 1
        0x90, // SWAP1
        0x03, // SUB (remaining - 1)
        0x63, 0xbe, 0xef, 0x00, 0x00, // PUSH4 0xbeef0000
        0x17, // OR
        0x60, 0x00, // PUSH1 0
        0x52, // MSTORE
        // STATICCALL(GAS, ADDRESS, 0, 32, 0, 0)
        0x60, 0x00, // retSize
        0x60, 0x00, // retOff
        0x60, 0x20, // argsSize
        0x60, 0x00, // argsOff
        0x30, // ADDRESS
        0x5a, // GAS
        0xfa, // STATICCALL
        0x50, // POP
        0x00, // STOP
    ]);
    let done_pc = code.len() as u8;
    code[done_patch] = done_pc;
    code.extend_from_slice(&[0x5b, 0x00]); // JUMPDEST, STOP
    Bytecode::new_raw(Bytes::from(code))
}

/// Builds a synthetic single-transaction block from the shared fixture witness by replacing
/// every contract's bytecode with `bytecode` and calling a fixture contract with a generous
/// gas budget.
pub(crate) fn synthetic_block_with_bytecode(
    bytecode: Bytecode,
    gas_limit: u64,
) -> (ChainSpec, BlockData) {
    let fixtures = TestFixtures::synthetic_shared();
    let chain_spec = ChainSpec::from_genesis(fixtures.load_genesis().expect("genesis"));
    let mut data = fixture_block_data();

    // Find a contract-calling transaction in the fixture block so its sender, nonce, and
    // target contract account are already present in the fixture witness.
    let BlockTransactions::Full(ref txs) = data.block.transactions else {
        panic!("expected full fixture transactions");
    };
    let (target_tx_idx, target_addr) = txs
        .iter()
        .enumerate()
        .find_map(|(idx, tx)| {
            let to = tx.inner.to()?;
            // Confirm this address has non-empty code in the witness.
            let db = WitnessDatabase {
                header: &data.block.header.inner,
                witness: &data.witness,
                contracts: &data.contracts,
            };
            let acct = db.basic_ref(to).ok().flatten()?;
            (acct.code.is_some()).then_some((idx, to))
        })
        .expect("fixture block must contain at least one contract call");

    // Substitute the target contract's bytecode in the contracts map (keeping its witnessed
    // code hash key intact) and keep all preceding transactions up to target_tx_idx so
    // nonces and prestate stay valid.
    let db = WitnessDatabase {
        header: &data.block.header.inner,
        witness: &data.witness,
        contracts: &data.contracts,
    };
    let code_hash = db.basic_ref(target_addr).unwrap().unwrap().code_hash;
    data.contracts.insert(code_hash, bytecode);

    // Raise block gas limit and construct a high-gas deposit call for the target tx so the
    // synthetic bytecode executes without hitting sender balance or nonce constraints.
    let BlockTransactions::Full(ref mut txs) = data.block.transactions else {
        unreachable!();
    };
    let orig = txs[target_tx_idx].clone();
    let sender: Address = orig.inner.inner.signer();
    let deposit = TxDeposit {
        source_hash: B256::from([0x11; 32]),
        from: sender,
        to: TxKind::Call(target_addr),
        mint: 0,
        value: U256::ZERO,
        gas_limit,
        is_system_transaction: false,
        input: Bytes::new(),
    };
    let sealed = Sealed::new_unchecked(deposit, orig.inner.tx_hash());
    let mut replacement = orig;
    replacement.inner.inner = alloy_consensus::transaction::Recovered::new_unchecked(
        OpTxEnvelope::Deposit(sealed),
        sender,
    );
    txs.truncate(target_tx_idx + 1);
    txs[target_tx_idx] = replacement;
    data.block.header.inner.gas_limit =
        data.block.header.inner.gas_limit.max(gas_limit.saturating_mul(2));

    (chain_spec, data)
}

#[test]
fn test_noop_tracer() {
    let opts = GethDebugTracingOptions {
        tracer: Some(GethDebugTracerType::BuiltInTracer(GethDebugBuiltInTracerType::NoopTracer)),
        ..Default::default()
    };
    assert!(opts.tracer.is_some());
}

#[test]
fn test_call_tracer_config() {
    let opts = GethDebugTracingOptions {
        tracer: Some(GethDebugTracerType::BuiltInTracer(GethDebugBuiltInTracerType::CallTracer)),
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
    let chain_spec =
        ChainSpec::from_genesis(TestFixtures::synthetic_shared().load_genesis().expect("genesis"));
    let BlockData { block, witness, contracts } = fixture_block_data();

    let err = trace_block(
        &chain_spec,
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
    let err = trace_block(&chain_spec, &block, &witness, &contracts, opts, default_ctx())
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
    let fixtures = TestFixtures::synthetic_shared();
    let chain_spec = ChainSpec::from_genesis(fixtures.load_genesis().expect("genesis"));
    let contracts: HashMap<B256, Bytecode> =
        fixtures.contracts.iter().map(|(hash, code)| (*hash, code.clone())).collect();

    let builtin = |tracer| GethDebugTracingOptions {
        tracer: Some(GethDebugTracerType::BuiltInTracer(tracer)),
        ..Default::default()
    };
    let geth_options = [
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

        for opts in &geth_options {
            let traces =
                trace_block(&chain_spec, block, &witness, &contracts, opts.clone(), default_ctx())
                    .unwrap_or_else(|e| panic!("block {number}: trace_block: {e:?}"));
            for (index, entry) in traces.iter().enumerate() {
                let TraceResult::Success { result, .. } = entry else {
                    panic!("block {number} tx {index}: block trace failed: {entry:?}");
                };
                let tx_hash = block.transactions.as_transactions().unwrap()[index].inner.tx_hash();
                let single = trace_transaction(
                    &chain_spec,
                    block,
                    index,
                    tx_hash,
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

        let block_parity =
            parity_trace_block(&chain_spec, block, &witness, &contracts, default_ctx())
                .unwrap_or_else(|e| panic!("block {number}: parity_trace_block: {e:?}"));
        for index in 0..block.transactions.len() {
            let tx_hash = block.transactions.as_transactions().unwrap()[index].inner.tx_hash();
            let single = parity_trace_transaction(
                &chain_spec,
                block,
                index,
                tx_hash,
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

    assert!(multi_tx_blocks > 0, "no fixture block carries more than one transaction");
    assert!(compared > 0, "nothing was compared");
}

#[test]
fn malformed_tracer_config_and_js_tracers_are_rejected_not_defaulted() {
    let chain_spec =
        ChainSpec::from_genesis(TestFixtures::synthetic_shared().load_genesis().expect("genesis"));
    let BlockData { block, witness, contracts } = fixture_block_data();

    let with_config = |tracer, config| GethDebugTracingOptions {
        tracer_config: GethDebugTracerConfig(config),
        ..builtin(tracer)
    };
    let js = GethDebugTracingOptions {
        tracer: Some(GethDebugTracerType::JsTracer(
            "{ result: function() { return {}; } }".to_string(),
        )),
        ..Default::default()
    };
    let rejected = [
        (
            with_config(
                GethDebugBuiltInTracerType::CallTracer,
                serde_json::json!({"onlyTopCall": "yes"}),
            ),
            "tracerConfig",
        ),
        (
            with_config(
                GethDebugBuiltInTracerType::PreStateTracer,
                serde_json::json!({"diffMode": "yes"}),
            ),
            "tracerConfig",
        ),
        (
            with_config(
                GethDebugBuiltInTracerType::FlatCallTracer,
                serde_json::json!({"convertParityErrors": "yes"}),
            ),
            "tracerConfig",
        ),
        (
            with_config(
                GethDebugBuiltInTracerType::MuxTracer,
                serde_json::json!({"notATracer": {}}),
            ),
            "tracerConfig",
        ),
        (js, "Unsupported tracer"),
    ];
    let first_tx_hash = block.transactions.as_transactions().unwrap()[0].inner.tx_hash();
    for (opts, needle) in rejected {
        let block_err =
            trace_block(&chain_spec, &block, &witness, &contracts, opts.clone(), default_ctx());
        let tx_err = trace_transaction(
            &chain_spec,
            &block,
            0,
            first_tx_hash,
            &witness,
            &contracts,
            opts,
            default_ctx(),
        );
        for err in [block_err.map(drop), tx_err.map(drop)] {
            assert!(
                matches!(&err, Err(TraceError::Request(msg)) if msg.contains(needle)),
                "expected a request error mentioning {needle:?}, got: {err:?}"
            );
        }
    }

    let opts = with_config(
        GethDebugBuiltInTracerType::CallTracer,
        serde_json::json!({"onlyTopCall": true}),
    );
    trace_block(&chain_spec, &block, &witness, &contracts, opts, default_ctx())
        .expect("a well-formed config must trace");
}

/// A synthetic block plus the four executor entry points, so limit tests read as
/// `(entry point, limits) -> outcome`.
struct Synthetic {
    chain_spec: ChainSpec,
    data: BlockData,
}

/// One executor entry point, traced over the block's last transaction for the `*Tx` variants.
#[derive(Clone)]
enum Entry {
    Block(GethDebugTracingOptions),
    Tx(GethDebugTracingOptions),
    ParityBlock,
    ParityTx,
}

impl Synthetic {
    fn new(bytecode: Bytecode, gas_limit: u64) -> Self {
        let (chain_spec, data) = synthetic_block_with_bytecode(bytecode, gas_limit);
        Self { chain_spec, data }
    }

    /// Like [`Self::new`], with the block's final deposit replicated into `copies` transactions
    /// (distinct deposit hashes), so a block can exceed a per-tx cap in aggregate while every
    /// individual transaction stays within it.
    fn replicated(bytecode: Bytecode, copies: usize) -> Self {
        let mut block = Self::new(bytecode, 5_000_000);
        let BlockTransactions::Full(ref mut txs) = block.data.block.transactions else {
            panic!("expected full transactions");
        };
        let template = txs.last().expect("at least one tx").clone();
        let sender = template.inner.inner.signer();
        let OpTxEnvelope::Deposit(ref sealed_dep) = *template.inner.inner.inner() else {
            panic!("expected deposit tx template");
        };
        let base_deposit = sealed_dep.inner().clone();
        for i in 1..copies {
            let dep = TxDeposit {
                source_hash: B256::from([(0x20 + i) as u8; 32]),
                ..base_deposit.clone()
            };
            let tx_hash = B256::from([(0x80 + i) as u8; 32]);
            let mut cloned = template.clone();
            cloned.inner.inner = alloy_consensus::transaction::Recovered::new_unchecked(
                OpTxEnvelope::Deposit(Sealed::new_unchecked(dep, tx_hash)),
                sender,
            );
            cloned.transaction_index = Some(txs.len() as u64);
            txs.push(cloned);
        }
        let header = &mut block.data.block.header.inner;
        header.gas_limit = header.gas_limit.saturating_mul(copies as u64 + 1);
        block
    }

    fn run(&self, entry: &Entry, limits: TraceLimits) -> Result<(), TraceError> {
        let Self { chain_spec, data: BlockData { block, witness, contracts } } = self;
        let ctx = TraceExecutionContext::new(limits);
        let target = block.transactions.len() - 1;
        let target_hash = block.transactions.as_transactions().unwrap()[target].inner.tx_hash();
        match entry.clone() {
            Entry::Block(opts) => {
                trace_block(chain_spec, block, witness, contracts, opts, ctx).map(drop)
            }
            Entry::Tx(opts) => trace_transaction(
                chain_spec,
                block,
                target,
                target_hash,
                witness,
                contracts,
                opts,
                ctx,
            )
            .map(drop),
            Entry::ParityBlock => {
                parity_trace_block(chain_spec, block, witness, contracts, ctx).map(drop)
            }
            Entry::ParityTx => parity_trace_transaction(
                chain_spec,
                block,
                target,
                target_hash,
                witness,
                contracts,
                ctx,
            )
            .map(drop),
        }
    }
}

fn frames(max_call_frames: u64) -> TraceLimits {
    TraceLimits { max_call_frames, ..TraceLimits::default() }
}

fn logs(max_logs: u64) -> TraceLimits {
    TraceLimits { max_logs, ..TraceLimits::default() }
}

/// Runs each `(block, entry, limits, expected)` case: `None` must trace, `Some(abort)` must
/// halt with exactly that typed reason.
fn assert_outcomes(cases: &[(&Synthetic, Entry, TraceLimits, Option<TraceAbort>)]) {
    for (i, (block, entry, limits, expected)) in cases.iter().enumerate() {
        match (block.run(entry, *limits), expected) {
            (Ok(()), None) => {}
            (Err(TraceError::Aborted(abort)), Some(want)) if abort == *want => {}
            (got, _) => panic!("case {i}: expected {expected:?}, got {got:?}"),
        }
    }
}

#[test]
fn call_frame_and_log_caps_abort_every_tracer_with_a_typed_reason() {
    let deep = Synthetic::new(deep_calls_bytecode(60), 5_000_000);
    let wide = Synthetic::new(wide_calls_bytecode(250), 5_000_000);
    let logging = Synthetic::new(many_logs_bytecode(150), 5_000_000);
    let frame_abort = |limit| Some(TraceAbort::CallFrameLimit { limit });
    let log_abort = |limit| Some(TraceAbort::LogLimit { limit });
    let default = GethDebugTracingOptions::default;
    assert_outcomes(&[
        // Deep recursion: within the cap it traces, and every tracer honors a tight cap.
        (&deep, Entry::Tx(call_tracer()), frames(200), None),
        (&deep, Entry::Tx(call_tracer()), frames(20), frame_abort(20)),
        (&deep, Entry::Tx(default()), frames(20), frame_abort(20)),
        (&deep, Entry::ParityTx, frames(20), frame_abort(20)),
        // Wide fan-out: the cap fires long before the deadline would.
        (&wide, Entry::Tx(call_tracer()), frames(500), None),
        (&wide, Entry::Block(call_tracer()), frames(50), frame_abort(50)),
        (&wide, Entry::ParityBlock, frames(50), frame_abort(50)),
        // Log loop.
        (&logging, Entry::Tx(call_tracer_with_logs()), logs(300), None),
        (&logging, Entry::Tx(call_tracer_with_logs()), logs(40), log_abort(40)),
        (&logging, Entry::Block(default()), logs(40), log_abort(40)),
        (&logging, Entry::ParityTx, logs(40), log_abort(40)),
    ]);
}

/// Call-frame and log limits are enforced per transaction, so a block of ten transactions whose
/// aggregate frames/logs exceed the per-tx cap still traces cleanly, while a cap below a single
/// transaction's usage aborts.
#[test]
fn per_tx_call_frame_and_log_limits_do_not_reject_large_multi_tx_blocks() {
    // Each transaction makes 3 call frames (1 top + 2 staticcalls) and emits 3 logs.
    let calls = Synthetic::replicated(wide_calls_bytecode(2), 10);
    let logging = Synthetic::replicated(many_logs_bytecode(3), 10);
    assert_outcomes(&[
        (&calls, Entry::Block(call_tracer()), frames(5), None),
        (&calls, Entry::Block(GethDebugTracingOptions::default()), frames(5), None),
        (&calls, Entry::ParityBlock, frames(5), None),
        (
            &calls,
            Entry::Block(call_tracer()),
            frames(2),
            Some(TraceAbort::CallFrameLimit { limit: 2 }),
        ),
        (&logging, Entry::Block(call_tracer_with_logs()), logs(5), None),
        (&logging, Entry::ParityBlock, logs(5), None),
        (
            &logging,
            Entry::Block(call_tracer_with_logs()),
            logs(2),
            Some(TraceAbort::LogLimit { limit: 2 }),
        ),
    ]);
}

#[test]
fn cheap_loop_hits_struct_log_budget_and_deadline() {
    // 25_000 iterations produce ~200_000 steps — well over a small struct-log byte budget, for
    // the default struct logger and a configured one (stack disabled) alike.
    let loop_block = Synthetic::new(cheap_loop_bytecode(25_000), 10_000_000);
    let budget = TraceLimits { max_struct_log_bytes: 16 * 1024, ..TraceLimits::default() };
    let no_stack = GethDebugTracingOptions {
        config: GethDefaultTracingOptions { disable_stack: Some(true), ..Default::default() },
        ..Default::default()
    };
    let over_budget = Some(TraceAbort::StructLogBudget { limit: 16 * 1024 });
    assert_outcomes(&[
        (&loop_block, Entry::Tx(GethDebugTracingOptions::default()), budget, over_budget.clone()),
        (&loop_block, Entry::Tx(no_stack), budget, over_budget),
    ]);

    // A long loop under callTracer (no struct-log budget) stops promptly at its deadline.
    let long_block = Synthetic::new(cheap_loop_bytecode(50_000_000), 10_000_000_000);
    let timeout = Duration::from_millis(30);
    let started = Instant::now();
    assert_outcomes(&[(
        &long_block,
        Entry::Tx(call_tracer()),
        TraceLimits { timeout, ..TraceLimits::default() },
        Some(TraceAbort::Timeout { timeout }),
    )]);
    assert!(started.elapsed() < Duration::from_secs(5), "elapsed {:?}", started.elapsed());
}

/// Dropping the request future cancels an active trace promptly, while the pool's CPU permit
/// and the caller's `hold_until_exit` value stay owned by the blocking closure until it
/// actually exits, even when it keeps running after observing the cancellation.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn dropping_future_cancels_trace_but_permits_stay_held_until_worker_exit() {
    let block = Arc::new(Synthetic::new(cheap_loop_bytecode(100_000_000), 10_000_000_000));
    let pool = TracePool::new(1, TraceLimits::default()).expect("trace pool");
    let held = Arc::new(());
    let (entered_tx, entered_rx) = oneshot::channel();
    let (traced_tx, traced_rx) = oneshot::channel();
    let (release_tx, release_rx) = mpsc::channel::<()>();

    let (worker_block, worker_pool, worker_held) =
        (Arc::clone(&block), pool.clone(), Arc::clone(&held));
    let handle = tokio::spawn(async move {
        worker_pool
            .run(worker_held, Instant::now(), None, move |ctx| {
                let _ = entered_tx.send(());
                let Synthetic { chain_spec, data } = &*worker_block;
                let target = data.block.transactions.len() - 1;
                let target_hash =
                    data.block.transactions.as_transactions().unwrap()[target].inner.tx_hash();
                let traced = trace_transaction(
                    chain_spec,
                    &data.block,
                    target,
                    target_hash,
                    &data.witness,
                    &data.contracts,
                    call_tracer(),
                    ctx,
                );
                let _ = traced_tx.send(traced.map(drop));
                // Keep running after the trace returns, as a slow-to-exit worker would.
                let _ = release_rx.recv();
                Ok(())
            })
            .await
    });

    entered_rx.await.expect("worker started");
    assert_eq!(pool.available_permits(), 0, "permit must be checked out while worker runs");

    // Abort the caller future (simulating client disconnect): the trace observes cancellation.
    handle.abort();
    let _ = handle.await;
    let traced = tokio::time::timeout(Duration::from_secs(5), traced_rx)
        .await
        .expect("cancelled trace must stop promptly")
        .expect("worker reports its trace result");
    assert!(matches!(traced, Err(TraceError::Aborted(TraceAbort::Cancelled))), "{traced:?}");

    // The worker is still running: both permits remain owned by it.
    assert_eq!(pool.available_permits(), 0, "permit must remain held while the worker runs");
    assert_eq!(Arc::strong_count(&held), 2, "held value must stay with the worker");

    release_tx.send(()).expect("worker waits for release");
    tokio::time::timeout(Duration::from_secs(5), pool.wait_idle())
        .await
        .expect("permit must be released once the worker exits");
    assert_eq!(Arc::strong_count(&held), 1, "held value is dropped when the worker exits");
}

/// A panic inside a blocking trace worker is caught, surfaces as `TraceError::Panic` with the
/// panic payload message, and releases the worker permit cleanly.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn worker_panic_returns_trace_error_panic() {
    let pool = TracePool::new(1, TraceLimits::default()).expect("trace pool");
    let err = pool
        .run((), Instant::now(), None, |_ctx| -> Result<(), TraceError> {
            panic!("synthetic worker panic")
        })
        .await
        .expect_err("panic must surface as Err");
    assert!(
        matches!(&err, TraceError::Panic(msg) if msg.contains("synthetic worker panic")),
        "got: {err:?}"
    );
    tokio::time::timeout(Duration::from_secs(5), pool.wait_idle())
        .await
        .expect("panicked worker must release its permit");
}

/// Both `trace_transaction` and `parity_trace_transaction` refuse to trace when the transaction
/// at `tx_index` does not match `expected_tx_hash`.
#[test]
fn single_tx_tracers_reject_mismatched_tx_hash() {
    let chain_spec =
        ChainSpec::from_genesis(TestFixtures::synthetic_shared().load_genesis().expect("genesis"));
    let BlockData { block, witness, contracts } = fixture_block_data();
    let wrong_hash = B256::from([0xee; 32]);

    let geth_err = trace_transaction(
        &chain_spec,
        &block,
        0,
        wrong_hash,
        &witness,
        &contracts,
        call_tracer(),
        default_ctx(),
    )
    .expect_err("mismatched hash must be rejected");
    assert!(matches!(geth_err, TraceError::Request(ref msg) if msg.contains("hash mismatch")));

    let parity_err = parity_trace_transaction(
        &chain_spec,
        &block,
        0,
        wrong_hash,
        &witness,
        &contracts,
        default_ctx(),
    )
    .expect_err("mismatched hash must be rejected");
    assert!(matches!(parity_err, TraceError::Request(ref msg) if msg.contains("hash mismatch")));
}

/// Streaming block traces into `BoundedJsonArrayWriter` matches `serde_json::to_string(&vec)`
/// byte-for-byte for every supported block tracer, and exceeding `max_response_size` aborts
/// mid-block before replaying subsequent transactions.
#[test]
fn streaming_block_traces_match_vec_and_abort_mid_block_on_size_limit() {
    use crate::raw_json::{BoundedJsonArrayWriter, RawJsonError};

    let chain_spec =
        ChainSpec::from_genesis(TestFixtures::synthetic_shared().load_genesis().expect("genesis"));
    let BlockData { block, witness, contracts } = fixture_block_data();

    let mux_opts = GethDebugTracingOptions {
        tracer: Some(GethDebugTracerType::BuiltInTracer(GethDebugBuiltInTracerType::MuxTracer)),
        tracer_config: GethDebugTracerConfig(serde_json::json!({
            "callTracer": {},
            "4byteTracer": null,
        })),
        ..Default::default()
    };
    let all_geth_opts = [
        GethDebugTracingOptions::default(),
        builtin(GethDebugBuiltInTracerType::CallTracer),
        builtin(GethDebugBuiltInTracerType::PreStateTracer),
        builtin(GethDebugBuiltInTracerType::FlatCallTracer),
        builtin(GethDebugBuiltInTracerType::FourByteTracer),
        builtin(GethDebugBuiltInTracerType::NoopTracer),
        mux_opts,
    ];

    for opts in all_geth_opts {
        let is_mux = matches!(
            opts.tracer,
            Some(GethDebugTracerType::BuiltInTracer(GethDebugBuiltInTracerType::MuxTracer))
        );
        let collected =
            trace_block(&chain_spec, &block, &witness, &contracts, opts.clone(), default_ctx())
                .expect("collect block trace");
        let expected_json = serde_json::to_string(&collected).expect("serialize collected");

        let mut writer =
            BoundedJsonArrayWriter::new(expected_json.len(), || Ok::<(), TraceAbort>(()))
                .expect("open array writer");
        trace_block_with_sink(
            &chain_spec,
            &block,
            &witness,
            &contracts,
            opts,
            default_ctx(),
            |entry| {
                writer.push(&entry).map_err(|e| TraceError::Request(e.to_string()))?;
                Ok(())
            },
        )
        .expect("stream block trace");
        let streamed = writer.finish().expect("finish array writer");
        if is_mux {
            // `MuxFrame` stores sub-tracers in a `HashMap`, so key iteration order varies across
            // runs while JSON structure and values stay identical.
            let got: serde_json::Value = serde_json::from_str(streamed.as_str()).unwrap();
            let want: serde_json::Value = serde_json::from_str(&expected_json).unwrap();
            assert_eq!(got, want);
        } else {
            assert_eq!(streamed.as_str(), expected_json);
        }
    }

    // Parity block trace streaming matches Vec output byte-for-byte too.
    let collected_parity =
        parity_trace_block(&chain_spec, &block, &witness, &contracts, default_ctx())
            .expect("collect parity block trace");
    let expected_parity = serde_json::to_string(&collected_parity).expect("serialize parity");
    let mut parity_writer =
        BoundedJsonArrayWriter::new(expected_parity.len(), || Ok::<(), TraceAbort>(()))
            .expect("open parity writer");
    parity_trace_block_with_sink(
        &chain_spec,
        &block,
        &witness,
        &contracts,
        default_ctx(),
        |trace| {
            parity_writer.push(&trace).map_err(|e| TraceError::Request(e.to_string()))?;
            Ok(())
        },
    )
    .expect("stream parity block trace");
    assert_eq!(parity_writer.finish().expect("finish parity").as_str(), expected_parity);

    // Mid-block size-limit abort stops replaying remaining transactions immediately.
    let multi = Synthetic::replicated(wide_calls_bytecode(4), 6);
    let total_txs = multi.data.block.transactions.len();
    assert!(total_txs >= 6);
    let full = trace_block(
        &multi.chain_spec,
        &multi.data.block,
        &multi.data.witness,
        &multi.data.contracts,
        call_tracer(),
        default_ctx(),
    )
    .expect("full multi-tx trace");
    let full_len = serde_json::to_string(&full).unwrap().len();
    // Allow room for only roughly the first two transactions.
    let tight_limit = full_len / 3;
    let mut emitted = 0usize;
    let mut writer =
        BoundedJsonArrayWriter::new(tight_limit, || Ok::<(), TraceAbort>(())).expect("open writer");
    let err = trace_block_with_sink(
        &multi.chain_spec,
        &multi.data.block,
        &multi.data.witness,
        &multi.data.contracts,
        call_tracer(),
        default_ctx(),
        |entry| {
            writer.push(&entry).map_err(|e| match e {
                RawJsonError::TooLarge { limit } => TraceError::Request(format!("limit {limit}")),
                RawJsonError::Aborted(a) => TraceError::Aborted(a),
                RawJsonError::Serialize(s) => TraceError::Request(s.to_string()),
            })?;
            emitted += 1;
            Ok(())
        },
    )
    .expect_err("tight limit must abort mid-block");
    assert!(matches!(err, TraceError::Request(ref msg) if msg.contains(&tight_limit.to_string())));
    assert!(
        emitted < total_txs,
        "must abort before tracing all transactions (emitted {emitted}/{total_txs})"
    );
}

/// `add_accessed_unchanged_accounts` checks the execution context and aborts when cancelled.
#[test]
fn add_accessed_unchanged_accounts_respects_cancellation() {
    use alloy_rpc_types_trace::geth::pre_state::DiffMode;
    use revm::{database::EmptyDB, state::Account};

    use super::builder::add_accessed_unchanged_accounts;

    let ctx = default_ctx();
    ctx.cancel.cancel();
    let mut state = EvmState::default();
    state.insert(Address::with_last_byte(1), Account::default());
    let err = add_accessed_unchanged_accounts(
        PreStateFrame::Diff(DiffMode::default()),
        &state,
        &EmptyDB::default(),
        &ctx,
    )
    .expect_err("cancelled context must abort prestate diff augmentation");
    assert_eq!(err, TraceAbort::Cancelled);
}

/// Builds a synthetic `CallTraceNode` arena with one root and `siblings` direct children (plus
/// an optional selfdestruct on the root) to exercise wide sibling call trees deterministically.
fn wide_sibling_arena(
    siblings: usize,
    root_selfdestruct: bool,
) -> Vec<revm_inspectors::tracing::types::CallTraceNode> {
    use revm_inspectors::tracing::types::{CallKind, CallTrace, CallTraceNode};

    let mut nodes = Vec::with_capacity(siblings + 1);
    nodes.push(CallTraceNode {
        parent: None,
        children: (1..=siblings).collect(),
        idx: 0,
        trace: CallTrace {
            depth: 0,
            success: true,
            kind: CallKind::Call,
            caller: Address::with_last_byte(0x01),
            address: Address::with_last_byte(0x02),
            selfdestruct_address: root_selfdestruct.then_some(Address::with_last_byte(0x02)),
            selfdestruct_refund_target: root_selfdestruct.then_some(Address::with_last_byte(0x03)),
            selfdestruct_transferred_value: root_selfdestruct.then_some(U256::from(1)),
            ..Default::default()
        },
        ..Default::default()
    });
    for i in 1..=siblings {
        nodes.push(CallTraceNode {
            parent: Some(0),
            children: Vec::new(),
            idx: i,
            trace: CallTrace {
                depth: 1,
                success: true,
                kind: CallKind::StaticCall,
                caller: Address::with_last_byte(0x02),
                address: Address::with_last_byte(0x04),
                gas_used: i as u64,
                ..Default::default()
            },
            ..Default::default()
        });
    }
    nodes
}

/// Our linear-time `build_call_frame` and `build_parity_traces` handle 20,000 sibling calls in
/// linear time (no `Vec::insert(0)` or `children.position(..)` quadratic blowup) while preserving
/// exact child and trailing-selfdestruct ordering.
#[test]
fn wide_sibling_call_and_parity_builders_run_in_linear_time_and_preserve_order() {
    use alloy_rpc_types_trace::geth::CallConfig;

    // 1. Small tree equivalence against upstream `revm-inspectors` builders (including selfdestruct
    //    placement at the end of children).
    let small = wide_sibling_arena(32, true);
    let call_cfg = CallConfig { only_top_call: Some(false), with_log: Some(true) };
    let expected_call = revm_inspectors::tracing::GethTraceBuilder::new_borrowed(&small)
        .geth_call_traces(call_cfg, 50_000);
    let actual_call =
        builder::build_call_frame(&small, call_cfg, 50_000, &default_ctx()).expect("call frame");
    assert_eq!(actual_call, expected_call);

    let info = TransactionInfo::default();
    let expected_parity = revm_inspectors::tracing::ParityTraceBuilder::new(
        small.clone(),
        None,
        TracingInspectorConfig::default_parity(),
    )
    .into_localized_transaction_traces(info);
    let actual_parity =
        builder::build_parity_traces(&small, info, &default_ctx()).expect("parity traces");
    assert_eq!(actual_parity, expected_parity);

    // 2. 20,000 siblings (at DEFAULT_TRACE_MAX_CALL_FRAMES) must build promptly in O(n).
    let wide = wide_sibling_arena(20_000, true);
    let t0 = Instant::now();
    let frame = builder::build_call_frame(&wide, call_cfg, 1_000_000, &default_ctx())
        .expect("wide call frame");
    let call_elapsed = t0.elapsed();
    assert_eq!(frame.calls.len(), 20_001);
    assert_eq!(frame.calls[0].gas_used, U256::from(1));
    assert_eq!(frame.calls[19_999].gas_used, U256::from(20_000));
    assert_eq!(frame.calls[20_000].typ, "SELFDESTRUCT");
    assert!(
        call_elapsed < Duration::from_secs(2),
        "build_call_frame took {call_elapsed:?} on 20,000 siblings (quadratic regression?)"
    );

    let t1 = Instant::now();
    let parity =
        builder::build_parity_traces(&wide, info, &default_ctx()).expect("wide parity traces");
    let parity_elapsed = t1.elapsed();
    assert_eq!(parity.len(), 20_002);
    assert_eq!(parity[1].trace.trace_address, vec![0]);
    assert_eq!(parity[20_000].trace.trace_address, vec![19_999]);
    assert_eq!(parity[20_001].trace.trace_address, vec![20_000]);
    assert!(
        parity_elapsed < Duration::from_secs(2),
        "build_parity_traces took {parity_elapsed:?} on 20,000 siblings (quadratic regression?)"
    );
}

/// Every frame builder (`call`, `prestate` pre & diff, `default` struct logger, `flat`/parity,
/// and `mux`) honors expired deadlines and cancellation tokens during frame construction.
#[test]
fn frame_builders_abort_on_expired_deadline_and_cancellation() {
    use alloy_rpc_types_trace::geth::{CallConfig, PreStateConfig, mux::MuxConfig};
    use revm::{
        context_interface::result::{ExecutionResult, Output, ResultAndState, SuccessReason},
        database::EmptyDB,
        state::Account,
    };

    let nodes = wide_sibling_arena(512, false);
    let mut state = EvmState::default();
    for i in 0..512u32 {
        let mut bytes = [0u8; 20];
        bytes[16..20].copy_from_slice(&i.to_be_bytes());
        let mut acc = Account::default();
        acc.mark_touch();
        state.insert(Address::from(bytes), acc);
    }

    let cancelled_ctx = default_ctx();
    cancelled_ctx.cancel.cancel();
    let expired_ctx = TraceExecutionContext {
        limits: TraceLimits { timeout: Duration::from_millis(1), ..TraceLimits::default() },
        deadline: Instant::now() - Duration::from_secs(1),
        cancel: tokio_util::sync::CancellationToken::new(),
    };

    for (ctx, expected_cancelled) in [(&cancelled_ctx, true), (&expired_ctx, false)] {
        let assert_abort = |res: Result<(), TraceAbort>, label: &str| {
            let err = res.expect_err(&format!("{label} must abort"));
            if expected_cancelled {
                assert_eq!(err, TraceAbort::Cancelled, "{label}");
            } else {
                assert!(matches!(err, TraceAbort::Timeout { .. }), "{label}: {err:?}");
            }
        };

        assert_abort(
            builder::build_call_frame(&nodes, CallConfig::default(), 21_000, ctx).map(|_| ()),
            "call",
        );
        assert_abort(
            builder::build_default_frame(
                &nodes,
                21_000,
                Bytes::new(),
                &GethDefaultTracingOptions::default(),
                ctx,
            )
            .map(|_| ()),
            "default",
        );
        for diff_mode in [false, true] {
            let cfg = PreStateConfig { diff_mode: Some(diff_mode), ..Default::default() };
            let err = builder::build_prestate_frame(&state, &cfg, &EmptyDB::default(), true, ctx)
                .expect_err("prestate must abort");
            match err {
                TraceError::Aborted(abort) => assert_abort(Err(abort), "prestate"),
                other => panic!("expected TraceError::Aborted, got {other:?}"),
            }
        }
        let err = builder::build_parity_traces(&nodes, TransactionInfo::default(), ctx)
            .expect_err("parity must abort");
        match err {
            TraceError::Aborted(abort) => assert_abort(Err(abort), "parity"),
            other => panic!("expected TraceError::Aborted, got {other:?}"),
        }

        let mux_cfg: MuxConfig =
            serde_json::from_value(serde_json::json!({"callTracer": {}, "prestateTracer": {}}))
                .unwrap();
        let mux = builder::GuardedMuxInspector::try_from_config(mux_cfg).unwrap();
        let res_and_state: ResultAndState<revm::context_interface::result::HaltReason> =
            ResultAndState {
                result: ExecutionResult::Success {
                    reason: SuccessReason::Stop,
                    gas: Default::default(),
                    logs: Vec::new(),
                    output: Output::Call(Bytes::new()),
                },
                state: state.clone(),
            };
        let err = mux
            .build_mux_frame(&res_and_state, &EmptyDB::default(), TransactionInfo::default(), ctx)
            .expect_err("mux must abort");
        match err {
            TraceError::Aborted(abort) => assert_abort(Err(abort), "mux"),
            other => panic!("expected TraceError::Aborted, got {other:?}"),
        }
    }
}
