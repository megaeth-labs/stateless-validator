//! Keyless deployments with purpose-built constructors, run on an in-memory state.
//!
//! The specs cover both ways mega-evm reaches the hook: sandboxes before REX4 run on an empty
//! external environment, later ones on the parent's.

use std::convert::Infallible;

use alloy_consensus::{Signed, TxLegacy, transaction::RlpEcdsaEncodableTx};
use alloy_primitives::{B256, Bytes, Signature, TxKind, address};
use alloy_rpc_types_trace::geth::{CallConfig, CallLogFrame, GethDefaultTracingOptions};
use mega_evm::{
    EmptyExternalEnv, IKeylessDeploy, KEYLESS_DEPLOY_ADDRESS, MegaEvm, MegaSpecId, MegaTransaction,
    MegaTransactionNew as _, alloy_sol_types::SolCall,
};
use revm::{
    Database,
    bytecode::opcode::{
        BALANCE, CALL, DUP1, GAS, JUMPDEST, JUMPI, LOG0, LOG1, POP, PUSH0, PUSH1, PUSH2, PUSH20,
        SELFDESTRUCT, SLOAD, SSTORE, STOP, SUB, SWAP1,
    },
    context::TxEnv,
    database::{CacheDB, EmptyDB},
    state::{AccountInfo, Bytecode},
};
use revm_inspectors::tracing::types::CallKind;
use tokio_util::sync::CancellationToken;

use super::*;
use crate::tracing_executor::{
    TraceAbort, TraceExecutionContext, TraceLimits, builder::build_call_frame,
    guard::GuardInspector,
};

const SPECS: [MegaSpecId; 5] =
    [MegaSpecId::REX2, MegaSpecId::REX3, MegaSpecId::REX4, MegaSpecId::REX5, MegaSpecId::REX6];

const CALLER: Address = address!("0000000000000000000000000000000000100000");
const CONTRACT: Address = address!("0000000000000000000000000000000000200000");
/// Reading this account cancels the trace.
const CANCEL_PROBE: Address = address!("0000000000000000000000000000000000300000");
/// Read only by code that keeps running after the cancellation.
const LATE_PROBE: Address = address!("0000000000000000000000000000000000400000");
const BENEFICIARY: Address = address!("0000000000000000000000000000000000500000");
/// What every deployment sends to its constructor.
const ENDOWMENT: U256 = U256::from_limbs([7, 0, 0, 0]);

/// In-memory state that logs account reads and cancels the trace on [`CANCEL_PROBE`].
#[derive(Debug)]
struct ProbeDb {
    inner: CacheDB<EmptyDB>,
    cancel: CancellationToken,
    reads: Vec<Address>,
}

impl Database for ProbeDb {
    type Error = Infallible;

    fn basic(&mut self, address: Address) -> Result<Option<AccountInfo>, Infallible> {
        self.reads.push(address);
        if address == CANCEL_PROBE {
            self.cancel.cancel();
        }
        self.inner.basic(address)
    }

    fn code_by_hash(&mut self, code_hash: B256) -> Result<Bytecode, Infallible> {
        self.inner.code_by_hash(code_hash)
    }

    fn storage(&mut self, address: Address, index: U256) -> Result<U256, Infallible> {
        self.inner.storage(address, index)
    }

    fn block_hash(&mut self, number: u64) -> Result<B256, Infallible> {
        self.inner.block_hash(number)
    }
}

type TestEvm = MegaEvm<ProbeDb, GuardInspector<TracingInspector>, EmptyExternalEnv>;

/// A guarded EVM with `code` deployed at [`CONTRACT`].
fn guarded_evm(
    spec: MegaSpecId,
    code: &[u8],
    limits: TraceLimits,
    struct_log_opts: Option<GethDefaultTracingOptions>,
    active: bool,
) -> TestEvm {
    let mut inner = CacheDB::new(EmptyDB::default());
    let code = Bytecode::new_raw(Bytes::copy_from_slice(code));
    inner.insert_account_info(CONTRACT, AccountInfo::from_bytecode(code));
    let ctx = TraceExecutionContext::new(limits);
    let db = ProbeDb { inner, cancel: ctx.cancel.clone(), reads: Vec::new() };

    let mut context = MegaContext::new(db, spec);
    context.modify_chain(|chain| {
        chain.operator_fee_scalar = Some(U256::ZERO);
        chain.operator_fee_constant = Some(U256::ZERO);
    });
    let tracing = TracingInspector::new(TracingInspectorConfig::all());
    let guard = GuardInspector::new(tracing, ctx, struct_log_opts, active);
    let hook = Rc::clone(&guard.sandbox);
    let mut evm = MegaEvm::new(context).with_inspector(guard);
    evm.set_keyless_sandbox_hook(hook);
    evm
}

fn run(evm: &mut TestEvm, to: Address, input: Vec<u8>) -> Result<(), TraceAbort> {
    let mut tx = MegaTransaction::new(TxEnv {
        caller: CALLER,
        kind: TxKind::Call(to),
        data: input.into(),
        gas_limit: 1_000_000_000,
        ..Default::default()
    });
    tx.enveloped_tx = Some(Bytes::new());
    evm.execute_transaction(tx).expect("transaction executes");
    evm.inspector.finish_tx()
}

/// Deploys `init_code` through `KeylessDeploy`, signed the way a keyless transaction is: a fixed
/// signature whose recovered signer nobody holds the key of.
fn deploy(evm: &mut TestEvm, init_code: &[u8]) -> Result<(), TraceAbort> {
    let tx = TxLegacy {
        gas_limit: 50_000_000,
        to: TxKind::Create,
        value: ENDOWMENT,
        input: Bytes::copy_from_slice(init_code),
        ..Default::default()
    };
    let scalar = U256::from_be_bytes([0x22; 32]);
    let signature = Signature::new(scalar, scalar, false);
    let mut encoded = Vec::new();
    tx.rlp_encode_signed(&signature, &mut encoded);
    let signer =
        Signed::new_unchecked(tx, signature, B256::ZERO).recover_signer().expect("a signer");
    evm.ctx.journaled_state.database.inner.insert_account_info(
        signer,
        AccountInfo::from_balance(U256::from(1_000_000_000_000_000_000_u64)),
    );

    let call = IKeylessDeploy::keylessDeployCall {
        keylessDeploymentTransaction: encoded.into(),
        gasLimitOverride: U256::from(100_000_000),
    };
    run(evm, KEYLESS_DEPLOY_ADDRESS, call.abi_encode())
}

fn read_balance(address: Address) -> Vec<u8> {
    [&[PUSH20][..], address.as_slice(), &[BALANCE, POP]].concat()
}

/// Appends a loop of seven opcodes per iteration.
fn spin(mut code: Vec<u8>, iterations: u16) -> Vec<u8> {
    code.push(PUSH2);
    code.extend(iterations.to_be_bytes());
    let [hi, lo] = u16::try_from(code.len()).unwrap().to_be_bytes();
    code.extend([JUMPDEST, PUSH1, 1, SWAP1, SUB, DUP1, PUSH2, hi, lo, JUMPI, POP]);
    code
}

/// A finished sandbox ends up beneath the intercepted call, on every spec that has sandboxes.
#[test]
fn sandbox_frames_are_grafted_under_the_intercepted_call() {
    for spec in SPECS {
        let mut evm = guarded_evm(spec, &[], TraceLimits::default(), None, true);

        deploy(&mut evm, &[PUSH0, POP, STOP]).expect("within bounds");

        evm.inspector
            .build_with(|tracing, _| {
                let nodes = tracing.traces().nodes();
                assert_eq!(nodes.len(), 2, "{spec:?}");
                assert_eq!(nodes[0].trace.address, KEYLESS_DEPLOY_ADDRESS, "{spec:?}");
                assert_eq!(nodes[0].children, [1], "{spec:?}");
                assert_eq!(nodes[1].trace.kind, CallKind::Create, "{spec:?}");
                let ops: Vec<u8> = nodes[1].trace.steps.iter().map(|step| step.op.get()).collect();
                assert_eq!(ops, [PUSH0, POP, STOP], "{spec:?}");
                Ok::<_, TraceAbort>(())
            })
            .expect("a live trace");
    }
}

/// A constructor's logs, the logs of what it calls, and its self-destruct are rendered where they
/// happened.
#[test]
fn sandbox_logs_and_selfdestruct_are_rendered_in_place() {
    let log = |topic| [PUSH1, topic, PUSH0, PUSH0, LOG1];
    let logging_contract = [&log(2)[..], &[STOP]].concat();
    let init_code = [
        &log(1)[..],
        &[PUSH0, PUSH0, PUSH0, PUSH0, PUSH0, PUSH20],
        CONTRACT.as_slice(),
        &[GAS, CALL, POP],
        &log(3),
        &[PUSH20],
        BENEFICIARY.as_slice(),
        &[SELFDESTRUCT],
    ]
    .concat();

    for spec in SPECS {
        let mut evm = guarded_evm(spec, &logging_contract, TraceLimits::default(), None, true);

        deploy(&mut evm, &init_code).expect("within bounds");

        let root = evm
            .inspector
            .build_with(|tracing, ctx| {
                let opts = CallConfig { with_log: Some(true), ..Default::default() };
                build_call_frame(tracing.traces().nodes(), opts, 0, ctx)
            })
            .expect("a live trace");
        let [constructor] = &root.calls[..] else { panic!("{spec:?}: {root:?}") };
        let [call, selfdestruct] = &constructor.calls[..] else { panic!("{spec:?}: {root:?}") };
        let contract = constructor.from.create(0);
        assert_eq!((&*constructor.typ, constructor.to), ("CREATE", Some(contract)), "{spec:?}");
        assert_eq!((&*call.typ, call.to), ("CALL", Some(CONTRACT)), "{spec:?}");

        assert_eq!(selfdestruct.typ, "SELFDESTRUCT", "{spec:?}");
        assert_eq!(selfdestruct.from, contract, "{spec:?}");
        assert_eq!(selfdestruct.to, Some(BENEFICIARY), "{spec:?}");
        assert_eq!(selfdestruct.value, Some(ENDOWMENT), "{spec:?}");

        // `position` counts the calls the frame made before the log. This constructor leaves no
        // code behind, and before REX5 such a deployment keeps no logs, so none are rendered.
        let logged = |address, topic, position, index| CallLogFrame {
            address: Some(address),
            topics: Some(vec![B256::with_last_byte(topic)]),
            data: Some(Bytes::new()),
            position: Some(position),
            index: Some(index),
        };
        let (by_constructor, by_call) = if spec.is_enabled(MegaSpecId::REX5) {
            (
                vec![logged(contract, 1, 0, 0), logged(contract, 3, 1, 2)],
                vec![logged(CONTRACT, 2, 0, 1)],
            )
        } else {
            Default::default()
        };
        assert_eq!(constructor.logs, by_constructor, "{spec:?}");
        assert_eq!(call.logs, by_call, "{spec:?}");
    }
}

/// Cancelling the trace while a constructor runs stops that constructor, whether the transaction
/// is being recorded or replayed ahead of the traced one.
#[test]
fn cancellation_stops_a_running_sandbox() {
    let init_code = [spin(read_balance(CANCEL_PROBE), 1_000), read_balance(LATE_PROBE)].concat();

    for spec in SPECS {
        for active in [true, false] {
            let mut evm = guarded_evm(spec, &[], TraceLimits::default(), None, active);

            let res = deploy(&mut evm, &init_code);

            assert_eq!(res, Err(TraceAbort::Cancelled), "{spec:?} active={active}");
            let reads = &evm.ctx.journaled_state.database.reads;
            assert!(reads.contains(&CANCEL_PROBE), "{spec:?} active={active}: not started");
            assert!(!reads.contains(&LATE_PROBE), "{spec:?} active={active}: ran to the end");
        }
    }
}

/// The caps count outer and sandbox events together: one intercepted call, one constructor, and
/// what the constructor does.
#[test]
fn sandbox_frames_and_logs_count_toward_the_transaction_caps() {
    let call = [PUSH0, PUSH0, PUSH0, PUSH0, PUSH0, PUSH0, PUSH0, CALL, POP];
    let calls = [&call.repeat(3)[..], &[STOP]].concat();
    let logs = [&[PUSH0, PUSH0, LOG0].repeat(3)[..], &[STOP]].concat();
    let run = |spec, init_code: &[u8], limits| {
        deploy(&mut guarded_evm(spec, &[], limits, None, true), init_code)
    };

    for spec in SPECS {
        let frames = |max_call_frames| TraceLimits { max_call_frames, ..Default::default() };
        assert_eq!(run(spec, &calls, frames(5)), Ok(()), "{spec:?}");
        for limit in [4, 1] {
            let aborted = Err(TraceAbort::CallFrameLimit { limit });
            assert_eq!(run(spec, &calls, frames(limit)), aborted, "{spec:?}");
        }

        let capped_logs = |max_logs| TraceLimits { max_logs, ..Default::default() };
        assert_eq!(run(spec, &logs, capped_logs(3)), Ok(()), "{spec:?}");
        let aborted = Err(TraceAbort::LogLimit { limit: 2 });
        assert_eq!(run(spec, &logs, capped_logs(2)), aborted, "{spec:?}");
    }
}

/// An abort raised in a sandbox or outside it stops the code that raised it at its next step, and
/// keeps the other execution from starting.
#[test]
fn an_abort_stops_the_sandbox_and_the_outer_execution() {
    let call = [PUSH0, PUSH0, PUSH0, PUSH0, PUSH0, PUSH0, PUSH0, CALL, POP];
    let code = [call.repeat(2), read_balance(LATE_PROBE)].concat();
    // Reached by the first inner call of a constructor and by the second of a plain contract.
    let limits = TraceLimits { max_call_frames: 2, ..Default::default() };

    for spec in SPECS {
        for sandbox_first in [true, false] {
            let mut evm = guarded_evm(spec, &code, limits, None, true);

            for in_sandbox in [sandbox_first, !sandbox_first] {
                let res = if in_sandbox {
                    deploy(&mut evm, &code)
                } else {
                    run(&mut evm, CONTRACT, Vec::new())
                };

                let case = format!("{spec:?} sandbox_first={sandbox_first} in={in_sandbox}");
                assert_eq!(res, Err(TraceAbort::CallFrameLimit { limit: 2 }), "{case}");
                let reads = &evm.ctx.journaled_state.database.reads;
                assert!(!reads.contains(&LATE_PROBE), "{case}: ran past the abort");
            }
        }
    }
}

/// Struct logs of a sandbox and of the next transaction draw on one request-wide budget, at the
/// same price: running the same code in both costs exactly twice what it costs alone.
#[test]
fn sandbox_steps_spend_the_request_struct_log_budget() {
    let code = [spin(vec![PUSH1, 1, PUSH0, SSTORE, PUSH0, SLOAD, POP], 100), vec![STOP]].concat();
    let opts = GethDefaultTracingOptions::default();
    assert!(opts.is_storage_enabled(), "storage entries must be part of the price");

    for spec in SPECS {
        let evm = |max_struct_log_bytes| {
            let limits = TraceLimits { max_struct_log_bytes, ..Default::default() };
            guarded_evm(spec, &code, limits, Some(opts), true)
        };
        let deploy_then_run = |limit| {
            let mut evm = evm(limit);
            assert_eq!(deploy(&mut evm, &code), Ok(()), "{spec:?}");
            evm.inspector.replace_inner(TracingInspector::new(TracingInspectorConfig::all()));
            run(&mut evm, CONTRACT, Vec::new())
        };
        let exceeded = |limit| Err(TraceAbort::StructLogBudget { limit });

        let mut direct = evm(u64::MAX);
        assert_eq!(run(&mut direct, CONTRACT, Vec::new()), Ok(()), "{spec:?}");
        let price = direct.inspector.bounds.struct_log_budget.as_ref().unwrap().borrow().used;

        assert_eq!(deploy_then_run(2 * price), Ok(()), "{spec:?}");
        assert_eq!(deploy_then_run(2 * price - 1), exceeded(2 * price - 1), "{spec:?}");
        assert_eq!(deploy(&mut evm(price - 1), &code), exceeded(price - 1), "{spec:?}");
    }
}
