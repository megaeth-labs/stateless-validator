//! Traces of a captured keyless deployment, whose constructor runs in a sandbox EVM nested in
//! the intercepted `KeylessDeploy` CALL.

use alloy_primitives::{Address, U256, address, bytes};
use alloy_rpc_types_trace::geth::CallFrame;
use mega_evm::KEYLESS_DEPLOY_ADDRESS;

use super::*;
use crate::data_provider::{
    BlockData,
    test_support::{keyless_deployments, keyless_fixture},
};

const DEPLOYED_ADDRESS: Address = address!("7a0d94f55792c434d74a40883c6ed8545e406d12");

fn builtin(tracer: GethDebugBuiltInTracerType) -> GethDebugTracingOptions {
    GethDebugTracingOptions {
        tracer: Some(GethDebugTracerType::BuiltInTracer(tracer)),
        ..Default::default()
    }
}

/// The captured block together with the position of its keyless deployment.
struct Fixture {
    chain_config: ChainConfig,
    data: BlockData,
    tx_index: usize,
}

impl Fixture {
    fn load() -> Self {
        let (chain_config, data, tx_index) = keyless_fixture();
        Self { chain_config, data, tx_index }
    }

    fn of_deployments(copies: u8) -> Self {
        let (chain_config, data) = keyless_deployments(copies);
        Self { chain_config, data, tx_index: 0 }
    }

    fn tx_hash(&self, index: usize) -> B256 {
        self.data.block.transactions.as_transactions().expect("full transactions")[index]
            .inner
            .tx_hash()
    }

    fn try_trace_tx(
        &self,
        index: usize,
        opts: GethDebugTracingOptions,
        limits: TraceLimits,
    ) -> Result<GethTrace, TraceError> {
        trace_transaction(
            &self.chain_config,
            &self.data.block,
            index,
            self.tx_hash(index),
            &self.data.witness,
            &self.data.contracts,
            opts,
            TraceExecutionContext::new(limits),
        )
    }

    fn trace_tx(&self, index: usize, opts: GethDebugTracingOptions) -> GethTrace {
        self.try_trace_tx(index, opts, TraceLimits::default()).expect("transaction trace")
    }

    fn call_frame(&self, index: usize) -> CallFrame {
        self.trace_tx(index, call_tracer()).try_into_call_frame().expect("call frame")
    }

    fn trace_block(&self, opts: GethDebugTracingOptions) -> Vec<GethTrace> {
        trace_block(
            &self.chain_config,
            &self.data.block,
            &self.data.witness,
            &self.data.contracts,
            opts,
            default_ctx(),
        )
        .expect("block trace")
        .into_iter()
        .map(|result| match result {
            TraceResult::Success { result, .. } => result,
            TraceResult::Error { error, .. } => panic!("transaction trace failed: {error}"),
        })
        .collect()
    }
}

#[test]
fn captured_keyless_deployment_matches_the_recorded_result() {
    let fixture = Fixture::load();

    let frame = fixture.call_frame(fixture.tx_index);

    // The output and transaction gas come from mega-evm's keyless_deploy_rex2_small replay
    // fixture of the same transaction.
    let output = bytes!(
        "000000000000000000000000000000000000000000000000000000000006580b"
        "0000000000000000000000007a0d94f55792c434d74a40883c6ed8545e406d12"
        "0000000000000000000000000000000000000000000000000000000000000060"
        "0000000000000000000000000000000000000000000000000000000000000000"
    );
    assert_eq!(frame.output, Some(output));
    assert_eq!(frame.to, Some(KEYLESS_DEPLOY_ADDRESS));
    assert_eq!(frame.error, None);
    assert_eq!(frame.gas_used, U256::from(187_588));
}

fn assert_call_constructor(frame: &CallFrame) {
    assert_eq!(frame.to, Some(KEYLESS_DEPLOY_ADDRESS));
    assert_eq!(frame.calls.len(), 1, "KeylessDeploy should have one constructor child");
    assert_eq!(frame.calls[0].typ, "CREATE");
    assert_eq!(frame.calls[0].to, Some(DEPLOYED_ADDRESS));
}

#[test]
fn call_tracer_renders_the_constructor() {
    let fixture = Fixture::load();

    assert_call_constructor(&fixture.call_frame(fixture.tx_index));
}

fn assert_localized_constructor(traces: &[LocalizedTransactionTrace]) {
    assert_eq!(traces.len(), 2, "expected the outer call and its constructor child");
    assert!(traces[0].trace.trace_address.is_empty());
    assert_eq!(traces[0].trace.subtraces, 1);
    assert_eq!(traces[1].trace.trace_address, [0]);
    assert_eq!(
        traces[1].trace.result.as_ref().and_then(|result| result.created_contract()),
        Some(DEPLOYED_ADDRESS),
    );
}

#[test]
fn flat_call_tracer_renders_the_constructor() {
    let fixture = Fixture::load();
    let opts = builtin(GethDebugBuiltInTracerType::FlatCallTracer);

    let traces = fixture
        .trace_tx(fixture.tx_index, opts)
        .try_into_flat_call_frame()
        .expect("flat call frame");

    assert_localized_constructor(&traces);
}

#[test]
fn struct_logger_renders_the_constructor_steps() {
    let fixture = Fixture::load();

    let frame = fixture
        .trace_tx(fixture.tx_index, GethDebugTracingOptions::default())
        .try_into_default_frame()
        .expect("struct log frame");

    let [create, first_step, ..] = frame.struct_logs.as_slice() else {
        panic!("expected a CREATE step and constructor steps");
    };
    assert_eq!((create.op.as_ref(), create.depth), ("CREATE", 1));
    assert_eq!((first_step.op.as_ref(), first_step.pc, first_step.depth), ("PUSH1", 0, 2));
}

#[test]
fn parity_traces_localize_the_constructor() {
    let Fixture { chain_config, data, tx_index } = &Fixture::load();

    let tx_traces = parity_trace_transaction(
        chain_config,
        &data.block,
        *tx_index,
        data.block.transactions.as_transactions().unwrap()[*tx_index].inner.tx_hash(),
        &data.witness,
        &data.contracts,
        default_ctx(),
    )
    .expect("transaction traces");
    let from_block: Vec<_> = parity_trace_block(
        chain_config,
        &data.block,
        &data.witness,
        &data.contracts,
        default_ctx(),
    )
    .expect("block traces")
    .into_iter()
    .filter(|trace| trace.transaction_position == Some(*tx_index as u64))
    .collect();

    assert_localized_constructor(&tx_traces);
    assert_eq!(tx_traces, from_block);
}

#[test]
fn mux_sub_tracers_render_the_constructor() {
    let fixture = Fixture::load();
    let opts = GethDebugTracingOptions {
        tracer_config: GethDebugTracerConfig(
            serde_json::json!({"callTracer": {}, "flatCallTracer": {}, "4byteTracer": null}),
        ),
        ..builtin(GethDebugBuiltInTracerType::MuxTracer)
    };

    let GethTrace::MuxTracer(mut mux) = fixture.trace_tx(fixture.tx_index, opts) else {
        panic!("expected a mux frame");
    };
    let mut sub_trace = |tracer| {
        mux.0.remove(&GethDebugTracerType::BuiltInTracer(tracer)).expect("requested sub-tracer")
    };
    let call = sub_trace(GethDebugBuiltInTracerType::CallTracer)
        .try_into_call_frame()
        .expect("call sub-trace");
    let flat = sub_trace(GethDebugBuiltInTracerType::FlatCallTracer)
        .try_into_flat_call_frame()
        .expect("flat call sub-trace");

    assert_call_constructor(&call);
    assert_eq!(call.calls, fixture.call_frame(fixture.tx_index).calls);
    assert_localized_constructor(&flat);
}

#[test]
fn block_trace_isolates_the_following_transaction() {
    let fixture = Fixture::load();

    let traces = fixture.trace_block(call_tracer());
    let frame_at = |index: usize| traces[index].clone().try_into_call_frame().expect("call frame");
    let following = frame_at(fixture.tx_index + 1);

    assert_call_constructor(&frame_at(fixture.tx_index));
    assert_eq!(following, fixture.call_frame(fixture.tx_index + 1));
    assert!(
        following.iter().all(|call| call.typ != "CREATE" || call.to != Some(DEPLOYED_ADDRESS)),
        "the constructor leaked into the following transaction"
    );
}

/// The retry repeats the deployment's call field for field, so a recording left over from the
/// deployment would pair with it.
#[test]
fn retried_deployment_shows_no_constructor_of_the_first() {
    let fixture = Fixture::of_deployments(2);

    let traces = fixture.trace_block(call_tracer());
    let frame_at = |index: usize| traces[index].clone().try_into_call_frame().expect("call frame");
    let (deployment, retry) = (frame_at(0), frame_at(1));
    let retry_alone = fixture.call_frame(1);

    assert_call_constructor(&deployment);
    assert_eq!(
        (retry.from, retry.to, retry.gas, &retry.input),
        (deployment.from, deployment.to, deployment.gas, &deployment.input),
        "the retry must repeat the deployment's call"
    );
    assert_eq!(retry.calls, [], "the deployment's constructor leaked into the block trace");
    assert_eq!(retry_alone.calls, [], "replaying the deployment ahead of the retry recorded it");
}

/// Recording the sandbox changes nothing but the frames it adds: without the hook the execution
/// ends in the same result, state, and resource usage, and every tracer renders the same trace.
#[test]
fn recording_the_sandbox_only_adds_its_frames() {
    let Fixture { chain_config, data, tx_index } = &Fixture::load();
    let run = |tracer: &TracerKind, hooked: bool| {
        let TracingEnv { transactions, ext_envs, db } =
            TracingEnv::new(&data.block, &data.witness, &data.contracts)
                .expect("tracing environment");
        let cache_db = CacheDB::new(&db);
        let target = &transactions[*tx_index];
        let mut state = State::builder().with_database_ref(&cache_db).build();
        let budget = tracer.struct_log_options();
        let guard = GuardInspector::new(tracer.create_inspector(), default_ctx(), budget, false);
        let mut executor = guard
            .start_executor(chain_config, &data.block.header.inner, &mut state, ext_envs)
            .expect("executor");
        replay_preceding_txs(&mut executor, transactions, *tx_index)
            .expect("preceding transactions");
        if !hooked {
            executor.clear_keyless_sandbox_hook();
        }
        let outcome =
            executor.run_transaction(&target.inner.inner).expect("keyless deployment").inner;
        executor.inspector_mut().finish_tx().expect("within bounds");
        let info = tx_info_at(&data.block, target, *tx_index);
        let trace = extract_trace_frame!(
            executor,
            tracer,
            outcome.result_and_state,
            target.inner.gas_limit(),
            info
        )
        .expect("trace");
        (outcome, trace)
    };
    let prestate = |diff_mode| {
        TracerKind::PreState(PreStateConfig { diff_mode: Some(diff_mode), ..Default::default() })
    };

    for tracer in [
        TracerKind::Call(CallConfig::default()),
        TracerKind::FlatCall(FlatCallConfig::default()),
        TracerKind::Default(GethDebugTracingOptions::default()),
        prestate(false),
        prestate(true),
    ] {
        let (hooked, mut trace) = run(&tracer, true);
        let (plain, plain_trace) = run(&tracer, false);

        assert_eq!(hooked.result, plain.result);
        assert_eq!(hooked.state, plain.state);
        let usage = |outcome: &mega_evm::MegaTransactionOutcome| {
            [
                outcome.data_size,
                outcome.kv_updates,
                outcome.compute_gas_used,
                outcome.state_growth_used,
            ]
        };
        assert_eq!(usage(&hooked), usage(&plain));

        if !matches!(tracer, TracerKind::PreState(_)) {
            assert_ne!(trace, plain_trace, "the constructor must be in the recorded trace");
        }
        match &mut trace {
            GethTrace::CallTracer(frame) => frame.calls.clear(),
            GethTrace::FlatCallTracer(frames) => {
                frames.retain(|frame| frame.trace.trace_address.is_empty());
                frames[0].trace.subtraces = 0;
            }
            GethTrace::Default(frame) => frame.struct_logs.clear(),
            _ => {}
        }
        assert_eq!(trace, plain_trace);
    }
}

/// Limits that the intercepted call alone stays within end the trace once the constructor exceeds
/// them, on every entry point and tracer.
#[test]
fn constructor_exceeding_the_limits_aborts_the_trace() {
    let fixture = Fixture::of_deployments(1);
    let Fixture { chain_config, data, .. } = &fixture;

    let one_frame = TraceLimits { max_call_frames: 1, ..Default::default() };
    let two_frames = TraceLimits { max_call_frames: 2, ..Default::default() };
    let no_steps = TraceLimits { max_struct_log_bytes: 1, ..Default::default() };
    let mux = GethDebugTracingOptions {
        tracer_config: GethDebugTracerConfig(serde_json::json!({"callTracer": {}})),
        ..builtin(GethDebugBuiltInTracerType::MuxTracer)
    };
    let over_frames = TraceAbort::CallFrameLimit { limit: 1 };
    let over_bytes = TraceAbort::StructLogBudget { limit: 1 };
    let cases = [
        (GethDebugTracingOptions::default(), one_frame, &over_frames),
        (GethDebugTracingOptions::default(), no_steps, &over_bytes),
        (call_tracer(), one_frame, &over_frames),
        (builtin(GethDebugBuiltInTracerType::PreStateTracer), one_frame, &over_frames),
        (builtin(GethDebugBuiltInTracerType::FlatCallTracer), one_frame, &over_frames),
        (builtin(GethDebugBuiltInTracerType::FourByteTracer), one_frame, &over_frames),
        (mux, one_frame, &over_frames),
    ];
    let block = |opts: &GethDebugTracingOptions, limits| {
        let ctx = TraceExecutionContext::new(limits);
        trace_block(chain_config, &data.block, &data.witness, &data.contracts, opts.clone(), ctx)
            .map(drop)
    };
    let assert_aborted = |res: Result<(), TraceError>, want: &TraceAbort, label: &str| match res {
        Err(TraceError::Aborted(got)) => assert_eq!(&got, want, "{label}"),
        other => panic!("{label}: expected {want:?}, got {other:?}"),
    };

    for (opts, limits, want) in &cases {
        let label = format!("{:?} {want:?}", opts.tracer);
        assert_aborted(fixture.try_trace_tx(0, opts.clone(), *limits).map(drop), want, &label);
        assert_aborted(block(opts, *limits), want, &label);
        fixture.try_trace_tx(0, opts.clone(), two_frames).expect("within the limits");
    }

    let parity_tx = |limits| {
        let ctx = TraceExecutionContext::new(limits);
        let hash = fixture.tx_hash(0);
        parity_trace_transaction(
            chain_config,
            &data.block,
            0,
            hash,
            &data.witness,
            &data.contracts,
            ctx,
        )
        .map(drop)
    };
    let parity_block = |limits| {
        let ctx = TraceExecutionContext::new(limits);
        parity_trace_block(chain_config, &data.block, &data.witness, &data.contracts, ctx).map(drop)
    };
    assert_aborted(parity_tx(one_frame), &over_frames, "parity transaction");
    assert_aborted(parity_block(one_frame), &over_frames, "parity block");
    parity_tx(two_frames).expect("within the limits");
}
