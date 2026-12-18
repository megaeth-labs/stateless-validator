//! Checkpointed, linear-time trace frame builders.
//!
//! Replaces `revm-inspectors`'s upstream result builders on the hot paths so:
//! 1. Call-tree assembly (`callTracer`) and parity trace-address construction (`flatCallTracer` /
//!    `trace_*`) run in linear time instead of the upstream `Vec::insert(0, ..)` and linear
//!    `children.position(..)` quadratic paths on wide sibling call trees.
//! 2. Every builder (`call`, `prestate`, `flat`/parity, default struct logger, and `mux`) checks
//!    [`TraceExecutionContext::check_runtime`] periodically so an expired deadline or cancelled
//!    request aborts promptly during frame construction rather than running unchecked.

use std::collections::{BTreeMap, VecDeque};

use alloy_primitives::{Address, B256, Bytes, U256, map::HashMap};
use alloy_rpc_types_eth::TransactionInfo;
use alloy_rpc_types_trace::{
    geth::{
        AccountChangeKind, AccountState, CallConfig, CallFrame, CallLogFrame, DefaultFrame,
        DiffMode, FourByteFrame, GethDebugBuiltInTracerType, GethDebugTracerType,
        GethDefaultTracingOptions, NoopFrame, PreStateConfig, PreStateFrame, PreStateMode,
        StructLog,
        mux::{MuxConfig, MuxFrame},
    },
    parity::{LocalizedTransactionTrace, TransactionTrace},
};
use revm::{
    DatabaseRef, Inspector,
    bytecode::opcode,
    context_interface::{
        ContextTr,
        result::{HaltReasonTr, ResultAndState},
    },
    handler::FrameResult,
    inspector::JournalExt,
    interpreter::{CallInputs, CallOutcome, CreateInputs, CreateOutcome, FrameInput, Interpreter},
    primitives::{KECCAK_EMPTY, Log},
    state::{AccountInfo, EvmState},
};
use revm_inspectors::tracing::{
    FourByteInspector, MuxError, TracingInspector, TracingInspectorConfig,
    types::{CallTraceNode, CallTraceStep},
};

use super::{
    TraceAbort, TraceError, TraceExecutionContext, frame_build_error, guard::TraceRecorder,
};

/// Bitmask controlling how often frame builders check the wall-clock deadline and cancel flag
/// (every 256 items).
const BUILD_CHECK_MASK: usize = 0xFF;

/// Builds a `callTracer` [`CallFrame`] tree in `O(n)` time with periodic deadline/cancellation
/// checks.
///
/// Mirrors `GethTraceBuilder::geth_call_traces`, replacing the upstream `Vec::insert(0, ..)`
/// sibling roll-up (quadratic in sibling count) and per-node ancestor walks with a single
/// top-down pass and bottom-up `push` + `reverse()`.
pub(super) fn build_call_frame(
    nodes: &[CallTraceNode],
    opts: CallConfig,
    gas_used: u64,
    ctx: &TraceExecutionContext,
) -> Result<CallFrame, TraceAbort> {
    ctx.check_runtime()?;
    if nodes.is_empty() {
        return Ok(CallFrame::default());
    }

    let include_logs = opts.with_log.unwrap_or_default();
    let main_node = &nodes[0];
    let mut root_frame = build_empty_call_frame_with_logs(main_node, include_logs, ctx)?;
    root_frame.gas_used = U256::from(gas_used);

    if opts.only_top_call.unwrap_or_default() {
        if let Some(selfdestruct) = main_node.geth_selfdestruct_call_trace() {
            root_frame.calls.push(selfdestruct);
        }
        ctx.check_runtime()?;
        return Ok(root_frame);
    }

    // Track whether each node or any of its ancestors failed in one O(n) pass (`parent < idx`
    // holds by `CallTraceArena` construction).
    let mut ancestor_or_self_failed = Vec::with_capacity(nodes.len());
    ancestor_or_self_failed.push(main_node.trace.is_error());

    let mut call_frames = Vec::with_capacity(nodes.len());
    // Push selfdestruct first so that pushing children in reverse index order and calling
    // `calls.reverse()` places children in execution order with selfdestruct last — matching
    // `revm-inspectors`'s `insert(0, ..)` layout in O(1) amortized per child.
    root_frame.calls.reserve(main_node.children.len() + usize::from(main_node.is_selfdestruct()));
    if let Some(selfdestruct) = main_node.geth_selfdestruct_call_trace() {
        root_frame.calls.push(selfdestruct);
    }
    call_frames.push(root_frame);

    for (idx, node) in nodes.iter().enumerate().skip(1) {
        if idx & BUILD_CHECK_MASK == 0 {
            ctx.check_runtime()?;
        }
        let failed =
            node.trace.is_error() || node.parent.is_some_and(|p| ancestor_or_self_failed[p]);
        ancestor_or_self_failed.push(failed);

        let mut frame = build_empty_call_frame_with_logs(node, include_logs && !failed, ctx)?;
        frame.calls.reserve(node.children.len() + usize::from(node.is_selfdestruct()));
        if let Some(selfdestruct) = node.geth_selfdestruct_call_trace() {
            frame.calls.push(selfdestruct);
        }
        call_frames.push(frame);
    }

    while let Some(mut call) = call_frames.pop() {
        let idx = call_frames.len();
        if idx & BUILD_CHECK_MASK == 0 {
            ctx.check_runtime()?;
        }
        call.calls.reverse();
        if let Some(parent) = nodes[idx].parent {
            call_frames[parent].calls.push(call);
        } else {
            debug_assert!(call_frames.is_empty(), "only one root node has no parent");
            ctx.check_runtime()?;
            return Ok(call);
        }
    }

    unreachable!("nodes is non-empty")
}

fn build_empty_call_frame_with_logs(
    node: &CallTraceNode,
    include_logs: bool,
    ctx: &TraceExecutionContext,
) -> Result<CallFrame, TraceAbort> {
    let mut frame = node.geth_empty_call_frame(false);
    if include_logs && !node.logs.is_empty() {
        frame.logs = Vec::with_capacity(node.logs.len());
        for (idx, log) in node.logs.iter().enumerate() {
            if idx & BUILD_CHECK_MASK == 0 {
                ctx.check_runtime()?;
            }
            frame.logs.push(CallLogFrame {
                address: Some(log.address),
                topics: Some(log.raw_log.topics().to_vec()),
                data: Some(log.raw_log.data.clone()),
                position: Some(log.position),
                index: Some(log.index),
            });
        }
    }
    Ok(frame)
}

struct StepStackItem<'a> {
    trace_node: &'a CallTraceNode,
    step: &'a CallTraceStep,
    call_child_id: Option<usize>,
}

fn is_call_like_op(op: u8) -> bool {
    matches!(
        op,
        opcode::CALL |
            opcode::DELEGATECALL |
            opcode::STATICCALL |
            opcode::CREATE |
            opcode::CALLCODE |
            opcode::CREATE2
    )
}

fn push_steps_on_stack<'a>(
    node: &'a CallTraceNode,
    stack: &mut VecDeque<StepStackItem<'a>>,
    ctx: &TraceExecutionContext,
) -> Result<(), TraceAbort> {
    let initial_len = stack.len();
    for (idx, step) in node.trace.steps.iter().rev().enumerate() {
        if idx & BUILD_CHECK_MASK == 0 {
            ctx.check_runtime()?;
        }
        stack.push_back(StepStackItem { trace_node: node, step, call_child_id: None });
    }

    let mut child_id = 0usize;
    for (scanned, i) in (initial_len..stack.len()).rev().enumerate() {
        if scanned & BUILD_CHECK_MASK == 0 {
            ctx.check_runtime()?;
        }
        let item = &mut stack[i];
        if is_call_like_op(item.step.op.get()) &&
            let Some(call_id) = node.children.get(child_id).copied()
        {
            item.call_child_id = Some(call_id);
            child_id += 1;
        }
    }
    Ok(())
}

fn convert_step_to_struct_log(
    step: &CallTraceStep,
    opts: &GethDefaultTracingOptions,
    depth: u64,
) -> StructLog {
    let error = step.status.is_some_and(|s| s.is_halt()).then(|| format!("{:?}", step.status));
    StructLog {
        depth,
        error,
        gas: step.gas_remaining,
        gas_cost: step.gas_cost,
        op: if step.op.is_valid() { step.op.as_str().into() } else { "Unknown".into() },
        pc: step.pc as u64,
        refund_counter: Some(step.gas_refund_counter),
        stack: if opts.is_stack_enabled() {
            step.stack.as_ref().map(|stack| stack.to_vec())
        } else {
            None
        },
        memory: if opts.is_memory_enabled() {
            step.memory.as_ref().map(|m| m.memory_chunks())
        } else {
            None
        },
        storage: None,
        return_data: None,
        memory_size: None,
    }
}

/// Builds a default struct-logger [`DefaultFrame`] with periodic deadline/cancellation checks.
pub(super) fn build_default_frame(
    nodes: &[CallTraceNode],
    receipt_gas_used: u64,
    return_value: Bytes,
    opts: &GethDefaultTracingOptions,
    ctx: &TraceExecutionContext,
) -> Result<DefaultFrame, TraceAbort> {
    ctx.check_runtime()?;
    if nodes.is_empty() {
        return Ok(DefaultFrame::default());
    }

    let mut step_count = 0usize;
    for (idx, node) in nodes.iter().enumerate() {
        if idx & BUILD_CHECK_MASK == 0 {
            ctx.check_runtime()?;
        }
        step_count += node.trace.steps.len();
    }

    let main_node = &nodes[0];
    let mut struct_logs = Vec::with_capacity(step_count);
    let mut storage: HashMap<Address, BTreeMap<B256, B256>> = HashMap::default();
    let mut step_stack = VecDeque::with_capacity(main_node.trace.steps.len());

    push_steps_on_stack(main_node, &mut step_stack, ctx)?;

    let mut processed = 0usize;
    while let Some(StepStackItem { trace_node, step, call_child_id }) = step_stack.pop_back() {
        if processed & BUILD_CHECK_MASK == 0 {
            ctx.check_runtime()?;
        }
        processed += 1;

        let mut log = convert_step_to_struct_log(step, opts, trace_node.trace.depth as u64 + 1);
        if opts.is_storage_enabled() {
            let contract_storage = storage.entry(trace_node.execution_address()).or_default();
            if let Some(change) = &step.storage_change {
                contract_storage.insert(change.key.into(), change.value.into());
            }
            if matches!(step.op.get(), opcode::SLOAD | opcode::SSTORE) {
                log.storage = Some(contract_storage.clone());
            }
        }
        if opts.is_return_data_enabled() {
            log.return_data = Some(step.returndata.clone());
        }
        struct_logs.push(log);

        if let Some(child_id) = call_child_id {
            push_steps_on_stack(&nodes[child_id], &mut step_stack, ctx)?;
        }
    }

    ctx.check_runtime()?;
    Ok(DefaultFrame {
        failed: !main_node.trace.success,
        gas: receipt_gas_used,
        return_value,
        struct_logs,
    })
}

fn load_account_code<DB: DatabaseRef>(db: &DB, db_acc: &AccountInfo) -> Option<Bytes> {
    db_acc.code.as_ref().map(|code| code.original_bytes()).or_else(|| {
        if db_acc.code_hash == KECCAK_EMPTY {
            None
        } else {
            db.code_by_hash_ref(db_acc.code_hash).ok().map(|code| code.original_bytes())
        }
    })
}

fn account_was_empty(account: &AccountInfo) -> bool {
    account.balance.is_zero() && account.nonce == 0 && account.code_hash == KECCAK_EMPTY
}

/// Builds a `prestateTracer` [`PreStateFrame`] with periodic deadline/cancellation checks,
/// matching `revm-inspectors`'s `geth_prestate_traces` (omitting accessed-but-unchanged accounts
/// in `diffMode` and honoring `disableCode` and `disableStorage`).
pub(super) fn build_prestate_frame<DB: DatabaseRef>(
    state: &EvmState,
    prestate_config: &PreStateConfig,
    db: &DB,
    ctx: &TraceExecutionContext,
) -> Result<PreStateFrame, TraceError> {
    ctx.check_runtime()?;
    let code_enabled = prestate_config.code_enabled();
    let storage_enabled = prestate_config.storage_enabled();
    if prestate_config.is_diff_mode() {
        build_prestate_diff_traces(state, db, code_enabled, storage_enabled, ctx)
    } else {
        build_prestate_pre_traces(state, db, code_enabled, storage_enabled, ctx)
    }
}

fn build_prestate_pre_traces<DB: DatabaseRef>(
    state: &EvmState,
    db: &DB,
    code_enabled: bool,
    storage_enabled: bool,
    ctx: &TraceExecutionContext,
) -> Result<PreStateFrame, TraceError> {
    let mut prestate = PreStateMode::default();
    let mut work = 0usize;

    for (addr, changed_acc) in state {
        if work & BUILD_CHECK_MASK == 0 {
            ctx.check_runtime()?;
        }
        work += 1;

        let db_acc = db
            .basic_ref(*addr)
            .map_err(|e| frame_build_error("PreState trace failed", e))?
            .unwrap_or_default();
        let code = code_enabled.then(|| load_account_code(db, &db_acc)).flatten();
        let mut acc_state = AccountState::from_account_info(db_acc.nonce, db_acc.balance, code);

        if storage_enabled {
            for (key, slot) in &changed_acc.storage {
                if work & BUILD_CHECK_MASK == 0 {
                    ctx.check_runtime()?;
                }
                work += 1;
                acc_state.storage.insert((*key).into(), slot.original_value.into());
            }
        }

        prestate.0.insert(*addr, acc_state);
    }

    ctx.check_runtime()?;
    Ok(PreStateFrame::Default(prestate))
}

fn build_prestate_diff_traces<DB: DatabaseRef>(
    state: &EvmState,
    db: &DB,
    code_enabled: bool,
    storage_enabled: bool,
    ctx: &TraceExecutionContext,
) -> Result<PreStateFrame, TraceError> {
    let mut state_diff = DiffMode::default();
    let mut account_change_kinds: HashMap<Address, (AccountChangeKind, AccountChangeKind)> =
        HashMap::with_capacity_and_hasher(state.len(), Default::default());
    let mut work = 0usize;

    for (addr, changed_acc) in state {
        if work & BUILD_CHECK_MASK == 0 {
            ctx.check_runtime()?;
        }
        work += 1;

        let db_acc = db
            .basic_ref(*addr)
            .map_err(|e| frame_build_error("PreState trace failed", e))?
            .unwrap_or_default();
        let pre_code = code_enabled.then(|| load_account_code(db, &db_acc)).flatten();

        let mut post_state = AccountState::from_account_info(
            changed_acc.info.nonce,
            changed_acc.info.balance,
            code_enabled
                .then(|| {
                    if changed_acc.info.code_hash == db_acc.code_hash {
                        pre_code.clone()
                    } else {
                        changed_acc.info.code.as_ref().map(|code| code.original_bytes())
                    }
                })
                .flatten(),
        );
        let mut pre_state = AccountState::from_account_info(db_acc.nonce, db_acc.balance, pre_code);

        if storage_enabled {
            for (key, slot) in changed_acc.storage.iter().filter(|(_, slot)| slot.is_changed()) {
                if work & BUILD_CHECK_MASK == 0 {
                    ctx.check_runtime()?;
                }
                work += 1;
                pre_state.storage.insert((*key).into(), slot.original_value.into());
                post_state.storage.insert((*key).into(), slot.present_value.into());
            }
        }

        state_diff.pre.insert(*addr, pre_state);

        let pre_change = if changed_acc.is_created() && account_was_empty(&db_acc) {
            AccountChangeKind::Create
        } else {
            AccountChangeKind::Modify
        };
        let post_change = if changed_acc.is_selfdestructed() {
            AccountChangeKind::SelfDestruct
        } else {
            AccountChangeKind::Modify
        };
        account_change_kinds.insert(*addr, (pre_change, post_change));

        if !changed_acc.is_selfdestructed() {
            state_diff.post.insert(*addr, post_state);
        }
    }

    ctx.check_runtime()?;
    state_diff.retain_changed().remove_zero_storage_values();
    ctx.check_runtime()?;

    let mut post_remove = Vec::new();
    for (idx, (addr, post_state)) in state_diff.post.iter_mut().enumerate() {
        if idx & BUILD_CHECK_MASK == 0 {
            ctx.check_runtime()?;
        }
        if account_change_kinds.get(addr).is_some_and(|ty| ty.1.is_selfdestruct()) {
            post_remove.push(*addr);
            continue;
        }
        if let Some(pre_state) = state_diff.pre.get(addr) {
            post_state.remove_matching_account_info(pre_state);
        }
    }
    for (idx, addr) in post_remove.into_iter().enumerate() {
        if idx & BUILD_CHECK_MASK == 0 {
            ctx.check_runtime()?;
        }
        state_diff.post.remove(&addr);
    }

    let mut pre_remove = Vec::new();
    for (idx, addr) in state_diff.pre.keys().enumerate() {
        if idx & BUILD_CHECK_MASK == 0 {
            ctx.check_runtime()?;
        }
        if account_change_kinds.get(addr).is_some_and(|ty| ty.0.is_created()) {
            pre_remove.push(*addr);
        }
    }
    for (idx, addr) in pre_remove.into_iter().enumerate() {
        if idx & BUILD_CHECK_MASK == 0 {
            ctx.check_runtime()?;
        }
        state_diff.pre.remove(&addr);
    }

    ctx.check_runtime()?;
    Ok(PreStateFrame::Diff(state_diff))
}

/// Streams Parity-style [`LocalizedTransactionTrace`]s directly into `on_trace` in linear time
/// with periodic deadline/cancellation checks.
///
/// Replaces `ParityTraceBuilder::trace_addresses` (which performed a linear
/// `parent.children.iter().position(..)` scan per child, quadratic in sibling count) with a
/// top-down pass over `parent.children`.
pub(super) fn build_parity_traces_with_sink(
    nodes: &[CallTraceNode],
    info: TransactionInfo,
    ctx: &TraceExecutionContext,
    mut on_trace: impl FnMut(LocalizedTransactionTrace) -> Result<(), TraceError>,
) -> Result<(), TraceError> {
    ctx.check_runtime()?;
    if nodes.is_empty() {
        return Ok(());
    }

    let mut trace_addresses = vec![Vec::new(); nodes.len()];
    let mut work = 0usize;
    for (parent_idx, parent) in nodes.iter().enumerate() {
        if parent_idx & BUILD_CHECK_MASK == 0 {
            ctx.check_runtime()?;
        }
        if parent.is_precompile() {
            continue;
        }
        for (child_pos, &child_idx) in parent.children.iter().enumerate() {
            if work & BUILD_CHECK_MASK == 0 {
                ctx.check_runtime()?;
            }
            work += 1;
            if !nodes[child_idx].is_precompile() {
                let mut addr = Vec::with_capacity(trace_addresses[parent_idx].len() + 1);
                addr.extend_from_slice(&trace_addresses[parent_idx]);
                addr.push(child_pos);
                trace_addresses[child_idx] = addr;
            }
        }
    }

    let localize = |trace: TransactionTrace| LocalizedTransactionTrace {
        trace,
        transaction_position: info.index,
        transaction_hash: info.hash,
        block_number: info.block_number,
        block_hash: info.block_hash,
    };

    let mut next_selfdestructs: Vec<TransactionTrace> = Vec::new();
    for (idx, (node, trace_address)) in nodes.iter().zip(trace_addresses).enumerate() {
        if idx & BUILD_CHECK_MASK == 0 {
            ctx.check_runtime()?;
        }
        if node.is_precompile() {
            continue;
        }

        let mut trace = node.parity_transaction_trace(trace_address);
        while let Some(pos) =
            next_selfdestructs.iter().rposition(|sd| sd.trace_address < trace.trace_address)
        {
            ctx.check_runtime()?;
            on_trace(localize(next_selfdestructs.remove(pos)))?;
        }

        if node.is_selfdestruct() {
            let mut addr = trace.trace_address.clone();
            addr.push(trace.subtraces);
            trace.subtraces += 1;
            if let Some(selfdestruct) = node.parity_selfdestruct_trace(addr) {
                next_selfdestructs.push(selfdestruct);
            }
        }

        on_trace(localize(trace))?;
    }

    while let Some(selfdestruct) = next_selfdestructs.pop() {
        ctx.check_runtime()?;
        on_trace(localize(selfdestruct))?;
    }

    ctx.check_runtime()?;
    Ok(())
}

/// Builds Parity-style [`LocalizedTransactionTrace`]s in linear time with periodic runtime checks.
pub(super) fn build_parity_traces(
    nodes: &[CallTraceNode],
    info: TransactionInfo,
    ctx: &TraceExecutionContext,
) -> Result<Vec<LocalizedTransactionTrace>, TraceError> {
    let mut traces = Vec::with_capacity(nodes.len());
    build_parity_traces_with_sink(nodes, info, ctx, |trace| {
        traces.push(trace);
        Ok(())
    })?;
    Ok(traces)
}

#[derive(Clone, Debug)]
enum MuxSubConfig {
    Call(CallConfig),
    PreState(PreStateConfig),
    FlatCall,
    Noop,
}

/// Local replacement for `revm_inspectors::tracing::MuxInspector` whose frame assembly uses our
/// checkpointed, linear-time builders and avoids cloning the `TracingInspector` arena for
/// `flatCallTracer`.
#[derive(Clone, Debug)]
pub(super) struct GuardedMuxInspector {
    four_byte: Option<FourByteInspector>,
    tracing: Option<TracingInspector>,
    configs: Vec<(GethDebugBuiltInTracerType, MuxSubConfig)>,
}

impl GuardedMuxInspector {
    pub(super) fn try_from_config(config: MuxConfig) -> Result<Self, MuxError> {
        let mut four_byte = None;
        let mut inspector_config = TracingInspectorConfig::none();
        let mut configs = Vec::new();

        for (tracer_type, tracer_config) in config.0 {
            let builtin = match tracer_type {
                GethDebugTracerType::BuiltInTracer(b) => b,
                _ => return Err(MuxError::UnsupportedTracerType(tracer_type)),
            };
            match builtin {
                GethDebugBuiltInTracerType::FourByteTracer => {
                    if tracer_config.is_some() {
                        return Err(MuxError::UnexpectedConfig(builtin));
                    }
                    four_byte = Some(FourByteInspector::default());
                }
                GethDebugBuiltInTracerType::CallTracer => {
                    let call_config = tracer_config
                        .ok_or(MuxError::MissingConfig(builtin))?
                        .into_call_config()?;
                    inspector_config
                        .merge(TracingInspectorConfig::from_geth_call_config(&call_config));
                    configs.push((builtin, MuxSubConfig::Call(call_config)));
                }
                GethDebugBuiltInTracerType::PreStateTracer => {
                    let prestate_config = tracer_config
                        .ok_or(MuxError::MissingConfig(builtin))?
                        .into_pre_state_config()?;
                    inspector_config
                        .merge(TracingInspectorConfig::from_geth_prestate_config(&prestate_config));
                    configs.push((builtin, MuxSubConfig::PreState(prestate_config)));
                }
                GethDebugBuiltInTracerType::NoopTracer => {
                    if tracer_config.is_some() {
                        return Err(MuxError::UnexpectedConfig(builtin));
                    }
                    configs.push((builtin, MuxSubConfig::Noop));
                }
                GethDebugBuiltInTracerType::FlatCallTracer => {
                    let flatcall_config = tracer_config
                        .ok_or(MuxError::MissingConfig(builtin))?
                        .into_flat_call_config()?;
                    inspector_config
                        .merge(TracingInspectorConfig::from_flat_call_config(&flatcall_config));
                    configs.push((builtin, MuxSubConfig::FlatCall));
                }
                GethDebugBuiltInTracerType::MuxTracer => {
                    return Err(MuxError::UnexpectedConfig(builtin));
                }
                GethDebugBuiltInTracerType::Erc7562Tracer => {
                    return Err(MuxError::UnsupportedTracerType(
                        GethDebugTracerType::BuiltInTracer(builtin),
                    ));
                }
            }
        }

        let tracing = (!configs.is_empty()).then(|| TracingInspector::new(inspector_config));
        Ok(Self { four_byte, tracing, configs })
    }

    pub(super) fn build_mux_frame<DB: DatabaseRef>(
        &self,
        result: &ResultAndState<impl HaltReasonTr>,
        db: &DB,
        tx_info: TransactionInfo,
        ctx: &TraceExecutionContext,
    ) -> Result<MuxFrame, TraceError> {
        ctx.check_runtime()?;
        let mut frame: HashMap<GethDebugTracerType, alloy_rpc_types_trace::geth::GethTrace> =
            HashMap::with_capacity_and_hasher(self.configs.len(), Default::default());

        for (tracer_type, config) in &self.configs {
            ctx.check_runtime()?;
            let trace = match config {
                MuxSubConfig::Call(call_config) => {
                    let Some(inspector) = &self.tracing else {
                        continue;
                    };
                    build_call_frame(
                        inspector.traces().nodes(),
                        *call_config,
                        result.result.tx_gas_used(),
                        ctx,
                    )?
                    .into()
                }
                MuxSubConfig::PreState(prestate_config) => {
                    if self.tracing.is_none() {
                        continue;
                    }
                    build_prestate_frame(&result.state, prestate_config, db, ctx)?.into()
                }
                MuxSubConfig::FlatCall => {
                    let Some(inspector) = &self.tracing else {
                        continue;
                    };
                    build_parity_traces(inspector.traces().nodes(), tx_info, ctx)?.into()
                }
                MuxSubConfig::Noop => NoopFrame::default().into(),
            };

            frame.insert(GethDebugTracerType::BuiltInTracer(*tracer_type), trace);
        }

        if let Some(inspector) = &self.four_byte {
            ctx.check_runtime()?;
            frame.insert(
                GethDebugTracerType::BuiltInTracer(GethDebugBuiltInTracerType::FourByteTracer),
                FourByteFrame::from(inspector).into(),
            );
        }

        ctx.check_runtime()?;
        Ok(MuxFrame(frame))
    }
}

impl TraceRecorder for GuardedMuxInspector {
    fn tracing_mut(&mut self) -> Option<&mut TracingInspector> {
        self.tracing.as_mut()
    }
}

impl<CTX> Inspector<CTX> for GuardedMuxInspector
where
    CTX: ContextTr<Journal: JournalExt>,
{
    #[inline]
    fn initialize_interp(&mut self, interp: &mut Interpreter, context: &mut CTX) {
        if let Some(ref mut inspector) = self.four_byte {
            inspector.initialize_interp(interp, context);
        }
        if let Some(ref mut inspector) = self.tracing {
            inspector.initialize_interp(interp, context);
        }
    }

    #[inline]
    fn step(&mut self, interp: &mut Interpreter, context: &mut CTX) {
        if let Some(ref mut inspector) = self.four_byte {
            inspector.step(interp, context);
        }
        if let Some(ref mut inspector) = self.tracing {
            inspector.step(interp, context);
        }
    }

    #[inline]
    fn step_end(&mut self, interp: &mut Interpreter, context: &mut CTX) {
        if let Some(ref mut inspector) = self.four_byte {
            inspector.step_end(interp, context);
        }
        if let Some(ref mut inspector) = self.tracing {
            inspector.step_end(interp, context);
        }
    }

    #[inline]
    fn log(&mut self, context: &mut CTX, log: Log) {
        if let Some(ref mut inspector) = self.four_byte {
            inspector.log(context, log.clone());
        }
        if let Some(ref mut inspector) = self.tracing {
            inspector.log(context, log);
        }
    }

    #[inline]
    fn log_full(&mut self, interp: &mut Interpreter, context: &mut CTX, log: Log) {
        if let Some(ref mut inspector) = self.four_byte {
            inspector.log_full(interp, context, log.clone());
        }
        if let Some(ref mut inspector) = self.tracing {
            inspector.log_full(interp, context, log);
        }
    }

    #[inline]
    fn call(&mut self, context: &mut CTX, inputs: &mut CallInputs) -> Option<CallOutcome> {
        if let Some(ref mut inspector) = self.four_byte {
            let _ = inspector.call(context, inputs);
        }
        if let Some(ref mut inspector) = self.tracing {
            return inspector.call(context, inputs);
        }
        None
    }

    #[inline]
    fn call_end(&mut self, context: &mut CTX, inputs: &CallInputs, outcome: &mut CallOutcome) {
        if let Some(ref mut inspector) = self.four_byte {
            inspector.call_end(context, inputs, outcome);
        }
        if let Some(ref mut inspector) = self.tracing {
            inspector.call_end(context, inputs, outcome);
        }
    }

    #[inline]
    fn create(&mut self, context: &mut CTX, inputs: &mut CreateInputs) -> Option<CreateOutcome> {
        if let Some(ref mut inspector) = self.four_byte {
            let _ = inspector.create(context, inputs);
        }
        if let Some(ref mut inspector) = self.tracing {
            return inspector.create(context, inputs);
        }
        None
    }

    #[inline]
    fn create_end(
        &mut self,
        context: &mut CTX,
        inputs: &CreateInputs,
        outcome: &mut CreateOutcome,
    ) {
        if let Some(ref mut inspector) = self.four_byte {
            inspector.create_end(context, inputs, outcome);
        }
        if let Some(ref mut inspector) = self.tracing {
            inspector.create_end(context, inputs, outcome);
        }
    }

    #[inline]
    fn selfdestruct(&mut self, contract: Address, target: Address, value: U256) {
        if let Some(ref mut inspector) = self.four_byte {
            <FourByteInspector as Inspector<CTX>>::selfdestruct(inspector, contract, target, value);
        }
        if let Some(ref mut inspector) = self.tracing {
            <TracingInspector as Inspector<CTX>>::selfdestruct(inspector, contract, target, value);
        }
    }

    #[inline]
    fn frame_start(
        &mut self,
        context: &mut CTX,
        frame_input: &mut FrameInput,
    ) -> Option<FrameResult> {
        if let Some(ref mut inspector) = self.four_byte {
            let _ = inspector.frame_start(context, frame_input);
        }
        if let Some(ref mut inspector) = self.tracing {
            return inspector.frame_start(context, frame_input);
        }
        None
    }

    #[inline]
    fn frame_end(
        &mut self,
        context: &mut CTX,
        frame_input: &FrameInput,
        frame_result: &mut FrameResult,
    ) {
        if let Some(ref mut inspector) = self.four_byte {
            inspector.frame_end(context, frame_input, frame_result);
        }
        if let Some(ref mut inspector) = self.tracing {
            inspector.frame_end(context, frame_input, frame_result);
        }
    }
}

#[cfg(test)]
mod tests {
    use std::time::{Duration, Instant};

    use revm_inspectors::tracing::types::{CallKind, CallTrace};

    use super::*;
    use crate::tracing_executor::TraceLimits;

    fn default_ctx() -> TraceExecutionContext {
        TraceExecutionContext::new(TraceLimits::default())
    }

    /// Builds a synthetic `CallTraceNode` arena with one root and `siblings` direct children
    /// (plus an optional selfdestruct on the root) to exercise wide sibling call trees
    /// deterministically.
    fn wide_sibling_arena(siblings: usize, root_selfdestruct: bool) -> Vec<CallTraceNode> {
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
                selfdestruct_refund_target: root_selfdestruct
                    .then_some(Address::with_last_byte(0x03)),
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
    /// linear time (no `Vec::insert(0)` or `children.position(..)` quadratic blowup) while
    /// preserving exact child and trailing-selfdestruct ordering.
    #[test]
    fn wide_sibling_call_and_parity_builders_run_in_linear_time_and_preserve_order() {
        // 1. Small tree equivalence against upstream `revm-inspectors` builders (including
        //    selfdestruct placement at the end of children).
        let small = wide_sibling_arena(32, true);
        let call_cfg = CallConfig { only_top_call: Some(false), with_log: Some(true) };
        let expected_call = revm_inspectors::tracing::GethTraceBuilder::new_borrowed(&small)
            .geth_call_traces(call_cfg, 50_000);
        let actual_call =
            build_call_frame(&small, call_cfg, 50_000, &default_ctx()).expect("call frame");
        assert_eq!(actual_call, expected_call);

        let info = TransactionInfo::default();
        let expected_parity = revm_inspectors::tracing::ParityTraceBuilder::new(
            small.clone(),
            None,
            TracingInspectorConfig::default_parity(),
        )
        .into_localized_transaction_traces(info);
        let actual_parity =
            build_parity_traces(&small, info, &default_ctx()).expect("parity traces");
        assert_eq!(actual_parity, expected_parity);

        // 2. 20,000 siblings (at DEFAULT_TRACE_MAX_CALL_FRAMES) must build promptly in O(n).
        let wide = wide_sibling_arena(20_000, true);
        let t0 = Instant::now();
        let frame =
            build_call_frame(&wide, call_cfg, 1_000_000, &default_ctx()).expect("wide call frame");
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
        let parity = build_parity_traces(&wide, info, &default_ctx()).expect("wide parity traces");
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
        use revm::{
            context_interface::result::{ExecutionResult, Output, SuccessReason},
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
                build_call_frame(&nodes, CallConfig::default(), 21_000, ctx).map(drop),
                "call",
            );
            assert_abort(
                build_default_frame(
                    &nodes,
                    21_000,
                    Bytes::new(),
                    &GethDefaultTracingOptions::default(),
                    ctx,
                )
                .map(drop),
                "default",
            );
            for diff_mode in [false, true] {
                let cfg = PreStateConfig { diff_mode: Some(diff_mode), ..Default::default() };
                let err = build_prestate_frame(&state, &cfg, &EmptyDB::default(), ctx)
                    .expect_err("prestate must abort");
                match err {
                    TraceError::Aborted(abort) => assert_abort(Err(abort), "prestate"),
                    other => panic!("expected TraceError::Aborted, got {other:?}"),
                }
            }
            let err = build_parity_traces(&nodes, TransactionInfo::default(), ctx)
                .expect_err("parity must abort");
            match err {
                TraceError::Aborted(abort) => assert_abort(Err(abort), "parity"),
                other => panic!("expected TraceError::Aborted, got {other:?}"),
            }

            let mux_cfg: MuxConfig = serde_json::from_value(
                serde_json::json!({"callTracer": {}, "prestateTracer": {}, "flatCallTracer": {}}),
            )
            .unwrap();
            let mux = GuardedMuxInspector::try_from_config(mux_cfg).unwrap();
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
                .build_mux_frame(
                    &res_and_state,
                    &EmptyDB::default(),
                    TransactionInfo::default(),
                    ctx,
                )
                .expect_err("mux must abort");
            match err {
                TraceError::Aborted(abort) => assert_abort(Err(abort), "mux"),
                other => panic!("expected TraceError::Aborted, got {other:?}"),
            }
        }

        // Mid-build periodic check: cancelling during streaming parity emission aborts at the
        // next BUILD_CHECK_MASK boundary instead of emitting all 513 traces.
        let mid_ctx = default_ctx();
        let mut emitted = 0usize;
        let err =
            build_parity_traces_with_sink(&nodes, TransactionInfo::default(), &mid_ctx, |_| {
                emitted += 1;
                if emitted == 1 {
                    mid_ctx.cancel.cancel();
                }
                Ok(())
            })
            .expect_err("mid-build cancellation must abort parity streaming");
        assert!(matches!(err, TraceError::Aborted(TraceAbort::Cancelled)), "{err:?}");
        assert!(emitted < nodes.len(), "aborted too late: emitted {emitted} of {}", nodes.len());
    }

    /// `build_prestate_frame` (`diffMode: true`) matches upstream `revm-inspectors`'s
    /// `geth_prestate_traces`: accessed-but-unchanged accounts are omitted from both `pre` and
    /// `post`, and `disableCode: true` suppresses `code` across changed accounts.
    #[test]
    fn prestate_diff_omits_unchanged_accounts_and_respects_disable_code() {
        use revm::{
            context_interface::result::{ExecutionResult, Output, SuccessReason},
            database::{CacheDB, EmptyDB},
            state::{Account, Bytecode, EvmStorageSlot},
        };

        let unchanged_addr = Address::with_last_byte(0x10);
        let modified_addr = Address::with_last_byte(0x20);
        let unchanged_code = Bytecode::new_raw(Bytes::from_static(&[0x60, 0x00, 0x00]));
        let modified_code = Bytecode::new_raw(Bytes::from_static(&[0x60, 0x01, 0x00]));

        let unchanged_info = AccountInfo::new(
            U256::from(1_000),
            3,
            unchanged_code.hash_slow(),
            unchanged_code.clone(),
        );
        let modified_pre_info = AccountInfo::new(
            U256::from(5_000),
            7,
            modified_code.hash_slow(),
            modified_code.clone(),
        );
        let modified_post_info = AccountInfo::new(
            U256::from(4_500),
            8,
            modified_code.hash_slow(),
            modified_code.clone(),
        );

        let mut db = CacheDB::new(EmptyDB::default());
        db.insert_account_info(unchanged_addr, unchanged_info.clone());
        db.insert_account_info(modified_addr, modified_pre_info);

        let mut unchanged_acc = Account::from(unchanged_info);
        unchanged_acc.mark_touch();

        let mut modified_acc = Account::from(modified_post_info);
        modified_acc.mark_touch();
        modified_acc.storage.insert(
            U256::from(1),
            EvmStorageSlot::new_changed(U256::from(10), U256::from(20), Default::default()),
        );

        let mut state = EvmState::default();
        state.insert(unchanged_addr, unchanged_acc);
        state.insert(modified_addr, modified_acc);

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

        for disable_code in [false, true] {
            let cfg = PreStateConfig {
                diff_mode: Some(true),
                disable_code: Some(disable_code),
                disable_storage: None,
            };
            let expected = revm_inspectors::tracing::GethTraceBuilder::new_borrowed(&[])
                .geth_prestate_traces(&res_and_state, &cfg, &db)
                .expect("upstream prestate diff");
            let actual =
                build_prestate_frame(&state, &cfg, &db, &default_ctx()).expect("local diff");
            assert_eq!(actual, expected, "disable_code={disable_code}");

            let PreStateFrame::Diff(diff) = actual else {
                panic!("expected DiffMode");
            };
            assert!(
                !diff.pre.contains_key(&unchanged_addr) && !diff.post.contains_key(&unchanged_addr),
                "accessed-but-unchanged account must be omitted (disable_code={disable_code})"
            );
            let pre_mod = diff.pre.get(&modified_addr).expect("modified account in pre");
            let post_mod = diff.post.get(&modified_addr).expect("modified account in post");
            if disable_code {
                assert!(pre_mod.code.is_none(), "disableCode must omit pre code");
                assert!(post_mod.code.is_none(), "disableCode must omit post code");
            } else {
                assert_eq!(pre_mod.code, Some(modified_code.original_bytes()));
            }
        }
    }
}
