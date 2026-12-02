use std::{
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
    time::{Duration, Instant},
};

use alloy_primitives::{Address, B256, Bytes, Sealed, TxKind, U256, map::HashMap};
use alloy_rpc_types_eth::BlockTransactions;
use alloy_rpc_types_trace::geth::{
    GethDebugBuiltInTracerType, GethDebugTracerConfig, GethDebugTracerType,
    GethDebugTracingOptions, GethDefaultTracingOptions, TraceResult,
};
use op_alloy_consensus::{OpTxEnvelope, TxDeposit};
use revm::state::Bytecode;
use stateless_core::{
    chain_spec::ChainSpec,
    light_witness::{LightWitness, LightWitnessExecutor},
};
use stateless_test_utils::fixtures::TestFixtures;
use tokio_util::sync::CancellationToken;

use super::*;
use crate::data_provider::{BlockData, test_support::fixture_block_data};

fn default_ctx() -> TraceExecutionContext {
    TraceExecutionContext::new(TraceLimits::default(), CancellationToken::new())
}

fn ctx_with_limits(limits: TraceLimits) -> TraceExecutionContext {
    TraceExecutionContext::new(limits, CancellationToken::new())
}

/// Emits bytecode that loops `n_calls` times issuing `STATICCALL` to itself, where each child
/// sees the `0xdead` marker in calldata and returns immediately.
pub(crate) fn wide_calls_bytecode(n_calls: u16) -> Bytecode {
    let mut code = Vec::new();
    // Child check: if CALLDATALOAD(0) == 0xdead -> STOP
    code.extend_from_slice(&[
        0x60,
        0x00, // PUSH1 0
        0x35, // CALLDATALOAD
        0x61,
        0xde,
        0xad, // PUSH2 0xdead
        0x14, // EQ
        0x15, // ISZERO
        0x60,
        0x0c, // PUSH1 0x0c (parent entry)
        0x57, // JUMPI
        0x00, // STOP (child exits)
        0x5b, // JUMPDEST (0x0c: parent entry)
        0x61,
        0xde,
        0xad, // PUSH2 0xdead
        0x60,
        0x00, // PUSH1 0
        0x52, // MSTORE
        0x61,
        (n_calls >> 8) as u8,
        n_calls as u8, // PUSH2 n_calls
    ]);
    let loop_pc = code.len() as u8;
    code.push(0x5b); // JUMPDEST (loop_pc)
    code.push(0x80); // DUP1
    code.push(0x15); // ISZERO
    let done_jump_patch = code.len() + 1;
    code.extend_from_slice(&[0x60, 0x00, 0x57]); // PUSH1 <done_pc>, JUMPI
    // STATICCALL(gas=0xffff, addr=ADDRESS, argsOff=0, argsSize=32, retOff=0, retSize=0)
    code.extend_from_slice(&[
        0x60, 0x00, // retSize = 0
        0x60, 0x00, // retOff = 0
        0x60, 0x20, // argsSize = 32
        0x60, 0x00, // argsOff = 0
        0x30, // ADDRESS
        0x61, 0xff, 0xff, // gas = 0xffff
        0xfa, // STATICCALL
        0x50, // POP
        0x60, 0x01, // PUSH1 1
        0x90, // SWAP1
        0x03, // SUB
        0x60, loop_pc, // PUSH1 loop_pc
        0x56,    // JUMP
    ]);
    let done_pc = code.len() as u8;
    code[done_jump_patch] = done_pc;
    code.extend_from_slice(&[0x5b, 0x00]); // JUMPDEST, STOP
    Bytecode::new_raw(Bytes::from(code))
}

/// Emits bytecode that recursively `STATICCALL`s itself `depth` levels deep.
///
/// Recursive invocations pass `0xBEEF_0000 | remaining` in calldata word 0; the root call
/// starts from `depth` regardless of external calldata.
pub(crate) fn deep_calls_bytecode(depth: u16) -> Bytecode {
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

/// Emits bytecode that loops `n_logs` times executing `LOG0(0, 0)`.
pub(crate) fn many_logs_bytecode(n_logs: u16) -> Bytecode {
    let mut code = Vec::new();
    code.extend_from_slice(&[0x61, (n_logs >> 8) as u8, n_logs as u8]); // PUSH2 n_logs
    let loop_pc = code.len() as u8;
    code.push(0x5b); // JUMPDEST
    code.push(0x80); // DUP1
    code.push(0x15); // ISZERO
    let done_patch = code.len() + 1;
    code.extend_from_slice(&[0x60, 0x00, 0x57]); // PUSH1 <done_pc>, JUMPI
    code.extend_from_slice(&[
        0x60, 0x00, // size = 0
        0x60, 0x00, // offset = 0
        0xa0, // LOG0
        0x60, 0x01, // PUSH1 1
        0x90, // SWAP1
        0x03, // SUB
        0x60, loop_pc, // PUSH1 loop_pc
        0x56,    // JUMP
    ]);
    let done_pc = code.len() as u8;
    code[done_patch] = done_pc;
    code.extend_from_slice(&[0x5b, 0x00]); // JUMPDEST, STOP
    Bytecode::new_raw(Bytes::from(code))
}

/// Emits bytecode that runs `iterations` rounds of a tight decrement loop.
pub(crate) fn cheap_loop_bytecode(iterations: u32) -> Bytecode {
    let mut code = Vec::new();
    code.push(0x63); // PUSH4
    code.extend_from_slice(&iterations.to_be_bytes());
    let loop_pc = code.len() as u8;
    code.push(0x5b); // JUMPDEST
    code.push(0x80); // DUP1
    code.push(0x15); // ISZERO
    let done_patch = code.len() + 1;
    code.extend_from_slice(&[0x60, 0x00, 0x57]); // PUSH1 <done_pc>, JUMPI
    code.extend_from_slice(&[
        0x60, 0x01, // PUSH1 1
        0x90, // SWAP1
        0x03, // SUB
        0x60, loop_pc, // PUSH1 loop_pc
        0x56,    // JUMP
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
fn js_tracer_is_rejected_by_executor() {
    let chain_spec =
        ChainSpec::from_genesis(TestFixtures::synthetic_shared().load_genesis().expect("genesis"));
    let BlockData { block, witness, contracts } = fixture_block_data();
    let opts = GethDebugTracingOptions {
        tracer: Some(GethDebugTracerType::JsTracer(
            "{ result: function() { return {}; } }".to_string(),
        )),
        ..Default::default()
    };

    let err = trace_block(&chain_spec, &block, &witness, &contracts, opts.clone(), default_ctx())
        .expect_err("custom JS tracer must be rejected in trace_block");
    assert!(
        matches!(&err, TraceError::Request(msg) if msg.contains("Unsupported tracer")),
        "got: {err:?}"
    );

    let err = trace_transaction(&chain_spec, &block, 0, &witness, &contracts, opts, default_ctx())
        .expect_err("custom JS tracer must be rejected in trace_transaction");
    assert!(
        matches!(&err, TraceError::Request(msg) if msg.contains("Unsupported tracer")),
        "got: {err:?}"
    );
}

#[test]
fn test_default_struct_logger() {
    let opts = GethDebugTracingOptions::default();
    assert!(opts.tracer.is_none());
    let _config = TracingInspectorConfig::from_geth_config(&opts.config);
}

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
                let single = trace_transaction(
                    &chain_spec,
                    block,
                    index,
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
            let single = parity_trace_transaction(
                &chain_spec,
                block,
                index,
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
fn malformed_tracer_config_is_rejected_not_defaulted() {
    let chain_spec =
        ChainSpec::from_genesis(TestFixtures::synthetic_shared().load_genesis().expect("genesis"));
    let BlockData { block, witness, contracts } = fixture_block_data();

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

        let err =
            trace_block(&chain_spec, &block, &witness, &contracts, opts.clone(), default_ctx())
                .expect_err("malformed config must fail the block trace");
        assert!(
            matches!(&err, TraceError::Request(msg) if msg.contains("tracerConfig")),
            "got: {err:?}"
        );

        let err =
            trace_transaction(&chain_spec, &block, 0, &witness, &contracts, opts, default_ctx())
                .expect_err("malformed config must fail the tx trace");
        assert!(
            matches!(&err, TraceError::Request(msg) if msg.contains("tracerConfig")),
            "got: {err:?}"
        );
    }

    let opts = GethDebugTracingOptions {
        tracer: Some(GethDebugTracerType::BuiltInTracer(GethDebugBuiltInTracerType::CallTracer)),
        tracer_config: GethDebugTracerConfig(serde_json::json!({"onlyTopCall": true})),
        ..Default::default()
    };
    trace_block(&chain_spec, &block, &witness, &contracts, opts, default_ctx())
        .expect("a well-formed config must trace");
}

#[test]
fn deep_call_tree_hits_call_frame_limit_across_tracers() {
    let (chain_spec, data) = synthetic_block_with_bytecode(deep_calls_bytecode(60), 5_000_000);
    let target_idx = data.block.transactions.len() - 1;

    let call_opts = GethDebugTracingOptions {
        tracer: Some(GethDebugTracerType::BuiltInTracer(GethDebugBuiltInTracerType::CallTracer)),
        ..Default::default()
    };

    // Control: succeeds when the cap accommodates the tree.
    let ok_limits = TraceLimits { max_call_frames: 200, ..TraceLimits::default() };
    trace_transaction(
        &chain_spec,
        &data.block,
        target_idx,
        &data.witness,
        &data.contracts,
        call_opts.clone(),
        ctx_with_limits(ok_limits),
    )
    .expect("deep call tree within cap must succeed");

    // Tight cap: callTracer, default struct logger, and parity tracer all abort cleanly.
    let tight_limits = TraceLimits { max_call_frames: 20, ..TraceLimits::default() };

    let err = trace_transaction(
        &chain_spec,
        &data.block,
        target_idx,
        &data.witness,
        &data.contracts,
        call_opts,
        ctx_with_limits(tight_limits),
    )
    .expect_err("callTracer must enforce call-frame limit");
    assert!(
        matches!(err, TraceError::Aborted(TraceAbort::CallFrameLimit { limit: 20 })),
        "{err:?}"
    );

    let err = trace_transaction(
        &chain_spec,
        &data.block,
        target_idx,
        &data.witness,
        &data.contracts,
        GethDebugTracingOptions::default(),
        ctx_with_limits(tight_limits),
    )
    .expect_err("default struct logger must enforce call-frame limit");
    assert!(
        matches!(err, TraceError::Aborted(TraceAbort::CallFrameLimit { limit: 20 })),
        "{err:?}"
    );

    let err = parity_trace_transaction(
        &chain_spec,
        &data.block,
        target_idx,
        &data.witness,
        &data.contracts,
        ctx_with_limits(tight_limits),
    )
    .expect_err("parity tracer must enforce call-frame limit");
    assert!(
        matches!(err, TraceError::Aborted(TraceAbort::CallFrameLimit { limit: 20 })),
        "{err:?}"
    );
}

#[test]
fn wide_call_tree_hits_call_frame_limit_before_deadline() {
    let (chain_spec, data) = synthetic_block_with_bytecode(wide_calls_bytecode(250), 5_000_000);
    let target_idx = data.block.transactions.len() - 1;

    let call_opts = GethDebugTracingOptions {
        tracer: Some(GethDebugTracerType::BuiltInTracer(GethDebugBuiltInTracerType::CallTracer)),
        ..Default::default()
    };

    // Control: succeeds under a sufficient limit.
    let ok_limits = TraceLimits { max_call_frames: 500, ..TraceLimits::default() };
    trace_transaction(
        &chain_spec,
        &data.block,
        target_idx,
        &data.witness,
        &data.contracts,
        call_opts.clone(),
        ctx_with_limits(ok_limits),
    )
    .expect("wide call tree within cap must succeed");

    // Tight cap: aborts cleanly with CallFrameLimit (not timeout).
    let tight_limits = TraceLimits { max_call_frames: 50, ..TraceLimits::default() };
    let err = trace_block(
        &chain_spec,
        &data.block,
        &data.witness,
        &data.contracts,
        call_opts,
        ctx_with_limits(tight_limits),
    )
    .expect_err("wide call tree must hit call-frame limit");
    assert!(
        matches!(err, TraceError::Aborted(TraceAbort::CallFrameLimit { limit: 50 })),
        "{err:?}"
    );

    let err = parity_trace_block(
        &chain_spec,
        &data.block,
        &data.witness,
        &data.contracts,
        ctx_with_limits(tight_limits),
    )
    .expect_err("parity block trace must hit call-frame limit");
    assert!(
        matches!(err, TraceError::Aborted(TraceAbort::CallFrameLimit { limit: 50 })),
        "{err:?}"
    );
}

#[test]
fn many_logs_hits_log_limit_before_deadline() {
    let (chain_spec, data) = synthetic_block_with_bytecode(many_logs_bytecode(150), 5_000_000);
    let target_idx = data.block.transactions.len() - 1;

    let call_with_logs = GethDebugTracingOptions {
        tracer: Some(GethDebugTracerType::BuiltInTracer(GethDebugBuiltInTracerType::CallTracer)),
        tracer_config: GethDebugTracerConfig(serde_json::json!({"withLog": true})),
        ..Default::default()
    };

    // Control: succeeds when the log cap is high enough.
    let ok_limits = TraceLimits { max_logs: 300, ..TraceLimits::default() };
    trace_transaction(
        &chain_spec,
        &data.block,
        target_idx,
        &data.witness,
        &data.contracts,
        call_with_logs.clone(),
        ctx_with_limits(ok_limits),
    )
    .expect("log loop within cap must succeed");

    // Tight cap: aborts cleanly with LogLimit across callTracer, default, and parity.
    let tight_limits = TraceLimits { max_logs: 40, ..TraceLimits::default() };

    let err = trace_transaction(
        &chain_spec,
        &data.block,
        target_idx,
        &data.witness,
        &data.contracts,
        call_with_logs,
        ctx_with_limits(tight_limits),
    )
    .expect_err("callTracer must enforce log limit");
    assert!(matches!(err, TraceError::Aborted(TraceAbort::LogLimit { limit: 40 })), "{err:?}");

    let err = trace_block(
        &chain_spec,
        &data.block,
        &data.witness,
        &data.contracts,
        GethDebugTracingOptions::default(),
        ctx_with_limits(tight_limits),
    )
    .expect_err("default struct logger must enforce log limit");
    assert!(matches!(err, TraceError::Aborted(TraceAbort::LogLimit { limit: 40 })), "{err:?}");

    let err = parity_trace_transaction(
        &chain_spec,
        &data.block,
        target_idx,
        &data.witness,
        &data.contracts,
        ctx_with_limits(tight_limits),
    )
    .expect_err("parity tracer must enforce log limit");
    assert!(matches!(err, TraceError::Aborted(TraceAbort::LogLimit { limit: 40 })), "{err:?}");
}

#[test]
fn cheap_loop_hits_struct_log_budget_and_deadline() {
    // 25_000 iterations produce ~200_000 steps — well over a small struct-log byte budget.
    let (chain_spec, data) = synthetic_block_with_bytecode(cheap_loop_bytecode(25_000), 10_000_000);
    let target_idx = data.block.transactions.len() - 1;

    let budget_limits = TraceLimits { max_struct_log_bytes: 16 * 1024, ..TraceLimits::default() };
    let err = trace_transaction(
        &chain_spec,
        &data.block,
        target_idx,
        &data.witness,
        &data.contracts,
        GethDebugTracingOptions::default(),
        ctx_with_limits(budget_limits),
    )
    .expect_err("default struct logger must stop once struct-log byte budget is exceeded");
    assert!(
        matches!(err, TraceError::Aborted(TraceAbort::StructLogBudget { limit: 16_384 })),
        "{err:?}"
    );

    // Non-default struct logger options (e.g. stack disabled) are still budgeted.
    let no_stack = GethDebugTracingOptions {
        config: GethDefaultTracingOptions { disable_stack: Some(true), ..Default::default() },
        ..Default::default()
    };
    let err = trace_transaction(
        &chain_spec,
        &data.block,
        target_idx,
        &data.witness,
        &data.contracts,
        no_stack,
        ctx_with_limits(budget_limits),
    )
    .expect_err("configured struct logger must also enforce struct-log byte budget");
    assert!(
        matches!(err, TraceError::Aborted(TraceAbort::StructLogBudget { limit: 16_384 })),
        "{err:?}"
    );

    // Deadline check on a long loop with callTracer (no struct-log budget active).
    let (long_spec, long_data) =
        synthetic_block_with_bytecode(cheap_loop_bytecode(50_000_000), 10_000_000_000);
    let long_idx = long_data.block.transactions.len() - 1;
    let short_timeout = Duration::from_millis(30);
    let timeout_limits = TraceLimits { timeout: short_timeout, ..TraceLimits::default() };
    let call_opts = GethDebugTracingOptions {
        tracer: Some(GethDebugTracerType::BuiltInTracer(GethDebugBuiltInTracerType::CallTracer)),
        ..Default::default()
    };
    let started = Instant::now();
    let err = trace_transaction(
        &long_spec,
        &long_data.block,
        long_idx,
        &long_data.witness,
        &long_data.contracts,
        call_opts,
        ctx_with_limits(timeout_limits),
    )
    .expect_err("long loop must stop when per-request deadline elapses");
    assert!(matches!(err, TraceError::Aborted(TraceAbort::Timeout { .. })), "{err:?}");
    assert!(
        started.elapsed() < Duration::from_secs(5),
        "timeout must abort promptly, elapsed {:?}",
        started.elapsed()
    );
}

/// Dropping the request future cancels an active blocking trace promptly and keeps the pool's
/// semaphore permit held until the worker thread actually exits.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn dropping_future_cancels_active_trace_and_releases_permit_on_exit() {
    let (chain_spec, data) =
        synthetic_block_with_bytecode(cheap_loop_bytecode(100_000_000), 10_000_000_000);
    let target_idx = data.block.transactions.len() - 1;
    let chain_spec = Arc::new(chain_spec);
    let data = Arc::new(data);

    let pool = TracePool::new(1, TraceLimits::default()).expect("trace pool");
    let entered = Arc::new(AtomicBool::new(false));
    let exited = Arc::new(AtomicBool::new(false));

    let entered_worker = Arc::clone(&entered);
    let exited_worker = Arc::clone(&exited);
    let spec_worker = Arc::clone(&chain_spec);
    let data_worker = Arc::clone(&data);

    let call_opts = GethDebugTracingOptions {
        tracer: Some(GethDebugTracerType::BuiltInTracer(GethDebugBuiltInTracerType::CallTracer)),
        ..Default::default()
    };

    let pool_clone = pool.clone();
    let handle = tokio::spawn(async move {
        pool_clone
            .run((), Instant::now(), None, move |ctx| {
                entered_worker.store(true, Ordering::Release);
                let res = trace_transaction(
                    &spec_worker,
                    &data_worker.block,
                    target_idx,
                    &data_worker.witness,
                    &data_worker.contracts,
                    call_opts,
                    ctx,
                );
                exited_worker.store(true, Ordering::Release);
                res
            })
            .await
    });

    // Wait until the blocking worker has actually entered EVM execution.
    let wait_start = Instant::now();
    while !entered.load(Ordering::Acquire) {
        assert!(wait_start.elapsed() < Duration::from_secs(5), "worker never started");
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
    assert_eq!(pool.available_permits(), 0, "permit must be checked out while worker runs");

    // Abort the caller future (simulating client disconnect).
    handle.abort();
    let _ = handle.await;

    // The worker must observe the cancellation flag and exit promptly, returning its permit
    // only after exiting.
    let cancel_start = Instant::now();
    while pool.available_permits() == 0 {
        assert!(
            cancel_start.elapsed() < Duration::from_secs(5),
            "cancelled worker did not release its permit promptly"
        );
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
    assert!(exited.load(Ordering::Acquire), "permit must not be released before worker exits");
}

/// While a blocking task ignores cancellation briefly, dropping the caller future does NOT
/// release the pool's permit early: the permit is owned by the blocking closure itself.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn blocking_task_owns_semaphore_permit_until_exit() {
    let pool = TracePool::new(1, TraceLimits::default()).expect("trace pool");
    let started = Arc::new(AtomicBool::new(false));
    let release_gate = Arc::new(AtomicBool::new(false));

    let started_w = Arc::clone(&started);
    let gate_w = Arc::clone(&release_gate);
    let pool_clone = pool.clone();
    let handle = tokio::spawn(async move {
        pool_clone
            .run((), Instant::now(), None, move |_ctx| {
                started_w.store(true, Ordering::Release);
                while !gate_w.load(Ordering::Acquire) {
                    std::thread::sleep(Duration::from_millis(5));
                }
                Ok::<(), TraceError>(())
            })
            .await
    });

    while !started.load(Ordering::Acquire) {
        tokio::time::sleep(Duration::from_millis(2)).await;
    }
    handle.abort();
    let _ = handle.await;

    // Even after the caller future has been dropped, the permit stays checked out because the
    // worker closure is still running.
    tokio::time::sleep(Duration::from_millis(30)).await;
    assert_eq!(pool.available_permits(), 0, "permit must remain held while blocking task runs");

    release_gate.store(true, Ordering::Release);
    let wait = Instant::now();
    while pool.available_permits() == 0 {
        assert!(wait.elapsed() < Duration::from_secs(5), "permit was not released after exit");
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
    assert_eq!(pool.available_permits(), 1);
}

/// Helper that replicates the final deposit transaction in a synthetic block `copies` times
/// (with distinct deposit hashes) so a multi-transaction block can exceed a per-tx cap in
/// aggregate while every individual transaction stays within the cap.
fn replicate_last_deposit_tx(data: &mut BlockData, copies: usize) {
    let BlockTransactions::Full(ref mut txs) = data.block.transactions else {
        panic!("expected full transactions");
    };
    let template = txs.last().expect("at least one tx").clone();
    let sender = template.inner.inner.signer();
    let OpTxEnvelope::Deposit(ref sealed_dep) = *template.inner.inner.inner() else {
        panic!("expected deposit tx template");
    };
    let base_deposit = sealed_dep.inner().clone();
    for i in 1..copies {
        let mut dep = base_deposit.clone();
        dep.source_hash = B256::from([(0x20 + i) as u8; 32]);
        let tx_hash = B256::from([(0x80 + i) as u8; 32]);
        let mut cloned = template.clone();
        cloned.inner.inner = alloy_consensus::transaction::Recovered::new_unchecked(
            OpTxEnvelope::Deposit(Sealed::new_unchecked(dep, tx_hash)),
            sender,
        );
        cloned.transaction_index = Some(txs.len() as u64);
        txs.push(cloned);
    }
    data.block.header.inner.gas_limit =
        data.block.header.inner.gas_limit.saturating_mul(copies as u64 + 1);
}

/// Call-frame and log limits are enforced per transaction, so a block containing many normal
/// transactions whose aggregate frames/logs exceed the per-tx cap still traces cleanly, while a
/// single transaction exceeding the cap aborts.
#[test]
fn per_tx_call_frame_and_log_limits_do_not_reject_large_multi_tx_blocks() {
    // 10 transactions each making 3 call frames (1 top + 2 staticcalls) = 30 total frames.
    let (chain_spec, mut call_data) =
        synthetic_block_with_bytecode(wide_calls_bytecode(2), 5_000_000);
    replicate_last_deposit_tx(&mut call_data, 10);

    let call_opts = GethDebugTracingOptions {
        tracer: Some(GethDebugTracerType::BuiltInTracer(GethDebugBuiltInTracerType::CallTracer)),
        ..Default::default()
    };

    // Per-tx cap of 5 is below the block total (30+) yet above each tx (3): block trace succeeds.
    let per_tx_ok = TraceLimits { max_call_frames: 5, ..TraceLimits::default() };
    trace_block(
        &chain_spec,
        &call_data.block,
        &call_data.witness,
        &call_data.contracts,
        call_opts.clone(),
        ctx_with_limits(per_tx_ok),
    )
    .expect("callTracer block trace must succeed when each tx is under max_call_frames");
    trace_block(
        &chain_spec,
        &call_data.block,
        &call_data.witness,
        &call_data.contracts,
        GethDebugTracingOptions::default(),
        ctx_with_limits(per_tx_ok),
    )
    .expect("default struct logger block trace must succeed when each tx is under max_call_frames");
    parity_trace_block(
        &chain_spec,
        &call_data.block,
        &call_data.witness,
        &call_data.contracts,
        ctx_with_limits(per_tx_ok),
    )
    .expect("parity block trace must succeed when each tx is under max_call_frames");

    // Per-tx cap of 2 is below a single tx's 3 frames: aborts with CallFrameLimit.
    let per_tx_tight = TraceLimits { max_call_frames: 2, ..TraceLimits::default() };
    let err = trace_block(
        &chain_spec,
        &call_data.block,
        &call_data.witness,
        &call_data.contracts,
        call_opts,
        ctx_with_limits(per_tx_tight),
    )
    .expect_err("single tx exceeding max_call_frames must abort");
    assert!(matches!(err, TraceError::Aborted(TraceAbort::CallFrameLimit { limit: 2 })), "{err:?}");

    // 10 transactions each emitting 3 logs = 30 total logs.
    let (log_spec, mut log_data) = synthetic_block_with_bytecode(many_logs_bytecode(3), 5_000_000);
    replicate_last_deposit_tx(&mut log_data, 10);
    let call_with_logs = GethDebugTracingOptions {
        tracer: Some(GethDebugTracerType::BuiltInTracer(GethDebugBuiltInTracerType::CallTracer)),
        tracer_config: GethDebugTracerConfig(serde_json::json!({"withLog": true})),
        ..Default::default()
    };

    let logs_ok = TraceLimits { max_logs: 5, ..TraceLimits::default() };
    trace_block(
        &log_spec,
        &log_data.block,
        &log_data.witness,
        &log_data.contracts,
        call_with_logs.clone(),
        ctx_with_limits(logs_ok),
    )
    .expect("callTracer block trace must succeed when each tx is under max_logs");
    parity_trace_block(
        &log_spec,
        &log_data.block,
        &log_data.witness,
        &log_data.contracts,
        ctx_with_limits(logs_ok),
    )
    .expect("parity block trace must succeed when each tx is under max_logs");

    let logs_tight = TraceLimits { max_logs: 2, ..TraceLimits::default() };
    let err = trace_block(
        &log_spec,
        &log_data.block,
        &log_data.witness,
        &log_data.contracts,
        call_with_logs,
        ctx_with_limits(logs_tight),
    )
    .expect_err("single tx exceeding max_logs must abort");
    assert!(matches!(err, TraceError::Aborted(TraceAbort::LogLimit { limit: 2 })), "{err:?}");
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
    assert_eq!(pool.available_permits(), 1);
}
