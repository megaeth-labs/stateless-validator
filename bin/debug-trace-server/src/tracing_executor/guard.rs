//! Per-request execution bounds ([`GuardInspector`]) and dedicated blocking worker pool
//! ([`TracePool`]) for EVM tracing.

mod sandbox;

use std::{
    cell::{Cell, OnceCell, RefCell},
    collections::{HashMap, HashSet},
    rc::Rc,
    sync::Arc,
    time::{Duration, Instant},
};

use alloy_consensus::Header;
use alloy_primitives::{Address, B256, Bytes, U256};
use alloy_rpc_types_trace::geth::GethDefaultTracingOptions;
use eyre::Result;
use mega_evm::{ExternalEnvs, MegaContext};
use revm::{
    Inspector, JournalEntry,
    bytecode::opcode,
    context_interface::ContextTr,
    database::State,
    handler::FrameResult,
    inspector::JournalExt,
    interpreter::{
        CallInputs, CallOutcome, CreateInputs, CreateOutcome, FrameInput, Gas, InstructionResult,
        Interpreter, InterpreterResult,
        interpreter_types::{InputsTr, Jumps, MemoryTr, ReturnData},
    },
    primitives::Log,
};
use revm_inspectors::tracing::{FourByteInspector, TracingInspector};
use stateless_core::{
    ChainConfig,
    evm_database::WitnessExtEnvs,
    executor::{TracedExecutor, ValidationError, start_traced_executor},
};
use tokio::sync::{Semaphore, oneshot};
use tokio_util::sync::CancellationToken;

use self::sandbox::SandboxGuard;
use super::TraceError;

pub const DEFAULT_TRACE_TIMEOUT_SECS: u64 = 60;
pub const MAX_TRACE_TIMEOUT_SECS: u64 = 86_400;
pub const DEFAULT_TRACE_MAX_CALL_FRAMES: u64 = 20_000;
pub const DEFAULT_TRACE_MAX_LOGS: u64 = 100_000;
pub const DEFAULT_TRACE_MAX_STRUCT_LOG_BYTES: u64 = 64 * 1024 * 1024;
pub const MAX_TRACE_CONCURRENT: u64 = 4_096;

const TRACE_WORKER_STACK_SIZE: usize = 8 * 1024 * 1024;
/// Check wall-clock deadline and cancel flag every 1024 EVM steps (plus on every frame/log hook).
const RUNTIME_CHECK_STEP_MASK: u64 = 0x3FF;

// Compact-JSON lower bounds per `StructLog` entry (pinned in `tests` below).
const ENTRY_BYTES: u64 = 60;
const STACK_FIELD: u64 = 10;
const STACK_WORD: u64 = 6;
const MEMORY_FIELD: u64 = 11;
const MEMORY_WORD: u64 = 69;
const STORAGE_FIELD: u64 = 12;
const STORAGE_SLOT: u64 = 138;
const RETURN_FIELD: u64 = 18;
const RETURN_BYTE: u64 = 2;

/// Default concurrent trace workers when `--trace-max-concurrent` is unset.
pub fn default_trace_max_concurrent() -> usize {
    std::thread::available_parallelism()
        .map(usize::from)
        .unwrap_or(4)
        .clamp(1, MAX_TRACE_CONCURRENT as usize)
}

/// Per-request and per-transaction resource and time bounds enforced during trace execution.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TraceLimits {
    pub timeout: Duration,
    pub max_call_frames: u64,
    pub max_logs: u64,
    pub max_struct_log_bytes: u64,
}

impl Default for TraceLimits {
    fn default() -> Self {
        Self {
            timeout: Duration::from_secs(DEFAULT_TRACE_TIMEOUT_SECS),
            max_call_frames: DEFAULT_TRACE_MAX_CALL_FRAMES,
            max_logs: DEFAULT_TRACE_MAX_LOGS,
            max_struct_log_bytes: DEFAULT_TRACE_MAX_STRUCT_LOG_BYTES,
        }
    }
}

/// Reason a trace execution was halted early by [`GuardInspector`] or [`TracePool`].
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum TraceAbort {
    #[error("trace exceeded call frame limit ({limit})")]
    CallFrameLimit { limit: u64 },
    #[error("trace exceeded log limit ({limit})")]
    LogLimit { limit: u64 },
    #[error(
        "trace struct logs exceeded the {limit}-byte limit; use a lighter tracer or disable \
         stack, memory, or storage capture"
    )]
    StructLogBudget { limit: u64 },
    #[error("trace execution timed out after {}", format_duration(*.timeout))]
    Timeout { timeout: Duration },
    #[error("trace execution cancelled")]
    Cancelled,
}

fn format_duration(d: Duration) -> String {
    if d.subsec_nanos() == 0 { format!("{}s", d.as_secs()) } else { format!("{}ms", d.as_millis()) }
}

/// Parses a positive Go-style duration string from `GethDebugTracingOptions::timeout`
/// (e.g. `"5s"`, `"500ms"`, `"1m30s"`, `"1.5s"`).
pub fn parse_trace_timeout(raw: &str) -> Result<Duration, String> {
    let s = raw.trim();
    if s.is_empty() || s.starts_with('-') {
        return Err(format!("timeout must be positive: '{raw}'"));
    }
    let mut rest = s.strip_prefix('+').unwrap_or(s);
    if rest.is_empty() {
        return Err(format!("invalid timeout '{raw}'"));
    }
    let mut total_nanos: u128 = 0;
    while !rest.is_empty() {
        let num_end = rest.find(|c: char| !c.is_ascii_digit() && c != '.').unwrap_or(rest.len());
        let (num, tail) = rest.split_at(num_end);
        let unit_end = tail.find(|c: char| c.is_ascii_digit() || c == '.').unwrap_or(tail.len());
        let (unit, next) = tail.split_at(unit_end);
        rest = next;
        let unit_nanos: u128 = match unit {
            "ns" => 1,
            "us" | "µs" | "μs" => 1_000,
            "ms" => 1_000_000,
            "s" => 1_000_000_000,
            "m" => 60 * 1_000_000_000,
            "h" => 3_600 * 1_000_000_000,
            _ => return Err(format!("invalid timeout unit '{unit}' in '{raw}'")),
        };
        let (whole_s, frac_s) = match num.split_once('.') {
            Some((w, f)) if !f.contains('.') && (!w.is_empty() || !f.is_empty()) => (w, f),
            None if !num.is_empty() => (num, ""),
            _ => return Err(format!("invalid timeout '{raw}'")),
        };
        let whole: u128 = if whole_s.is_empty() {
            0
        } else {
            whole_s.parse().map_err(|_| format!("invalid or overflowing timeout '{raw}'"))?
        };
        let mut frac = 0u128;
        for ch in frac_s.chars().rev() {
            let d = ch.to_digit(10).ok_or_else(|| format!("invalid timeout '{raw}'"))? as u128;
            frac = d
                .checked_mul(unit_nanos)
                .and_then(|v| v.checked_add(frac))
                .ok_or_else(|| format!("timeout overflow: '{raw}'"))? /
                10;
        }
        let part = whole
            .checked_mul(unit_nanos)
            .and_then(|v| v.checked_add(frac))
            .ok_or_else(|| format!("timeout overflow: '{raw}'"))?;
        total_nanos =
            total_nanos.checked_add(part).ok_or_else(|| format!("timeout overflow: '{raw}'"))?;
    }
    if total_nanos == 0 {
        return Err(format!("timeout must be positive: '{raw}'"));
    }
    let secs = u64::try_from(total_nanos / 1_000_000_000)
        .map_err(|_| format!("timeout overflow: '{raw}'"))?;
    Ok(Duration::new(secs, (total_nanos % 1_000_000_000) as u32))
}

/// Adds `timeout` to `base` without overflowing into an immediate past deadline.
pub fn safe_deadline(base: Instant, timeout: Duration) -> Instant {
    base.checked_add(timeout)
        .or_else(|| base.checked_add(Duration::from_secs(365 * 86_400)))
        .expect("monotonic clock has at least one year of headroom")
}

/// Runtime context threaded through a single trace execution: limits, deadline, and cancel token.
#[derive(Debug, Clone)]
pub struct TraceExecutionContext {
    pub limits: TraceLimits,
    pub deadline: Instant,
    pub cancel: CancellationToken,
}

impl TraceExecutionContext {
    #[cfg(test)]
    pub fn new(limits: TraceLimits) -> Self {
        Self {
            deadline: safe_deadline(Instant::now(), limits.timeout),
            limits,
            cancel: CancellationToken::new(),
        }
    }

    #[inline]
    pub fn check_runtime(&self) -> Result<(), TraceAbort> {
        if self.cancel.is_cancelled() {
            Err(TraceAbort::Cancelled)
        } else if Instant::now() >= self.deadline {
            Err(TraceAbort::Timeout { timeout: self.limits.timeout })
        } else {
            Ok(())
        }
    }
}

/// Incremental lower-bound JSON byte counter for the default struct logger.
struct StructLogBudget {
    opts: GethDefaultTracingOptions,
    limit: u64,
    used: u64,
    storage_slots: HashMap<Address, HashSet<B256>>,
    pending_storage: Option<(Address, usize)>,
}

impl StructLogBudget {
    fn new(opts: GethDefaultTracingOptions, limit: u64) -> Self {
        Self { opts, limit, used: 0, storage_slots: HashMap::new(), pending_storage: None }
    }

    fn reset_tx(&mut self) {
        self.storage_slots.clear();
        self.pending_storage = None;
    }

    fn charge(&mut self, bytes: u64) -> Result<(), TraceAbort> {
        self.used = self.used.saturating_add(bytes);
        if self.used <= self.limit {
            Ok(())
        } else {
            Err(TraceAbort::StructLogBudget { limit: self.limit })
        }
    }

    fn charge_step<CTX: ContextTr<Journal: JournalExt>>(
        &mut self,
        interp: &Interpreter,
        context: &CTX,
    ) -> Result<(), TraceAbort> {
        let mut bytes = ENTRY_BYTES;
        let add_list = |b: &mut u64, field: u64, n: u64, item: u64| {
            *b = b.saturating_add(field.saturating_add(n.saturating_mul(item)));
        };
        if self.opts.is_stack_enabled() {
            add_list(&mut bytes, STACK_FIELD, interp.stack.len() as u64, STACK_WORD);
        }
        if self.opts.is_memory_enabled() {
            add_list(
                &mut bytes,
                MEMORY_FIELD,
                (interp.memory.size() as u64).div_ceil(32),
                MEMORY_WORD,
            );
        }
        if self.opts.is_return_data_enabled() {
            add_list(
                &mut bytes,
                RETURN_FIELD,
                interp.return_data.buffer().len() as u64,
                RETURN_BYTE,
            );
        }
        if self.opts.is_storage_enabled() &&
            matches!(interp.bytecode.opcode(), opcode::SLOAD | opcode::SSTORE)
        {
            let addr = interp.input.target_address();
            let slots = self.storage_slots.get(&addr).map_or(0, HashSet::len) as u64;
            add_list(&mut bytes, STORAGE_FIELD, slots, STORAGE_SLOT);
            self.pending_storage = Some((addr, context.journal_ref().journal().len()));
        }
        self.charge(bytes)
    }

    fn charge_storage_access<CTX: ContextTr<Journal: JournalExt>>(
        &mut self,
        context: &CTX,
    ) -> Result<(), TraceAbort> {
        let Some((addr, journal_len)) = self.pending_storage.take() else {
            return Ok(());
        };
        let journal = context.journal_ref().journal();
        if journal.len() != journal_len &&
            let Some(
                JournalEntry::StorageChanged { key, .. } | JournalEntry::StorageWarmed { key, .. },
            ) = journal.last() &&
            self.storage_slots.entry(addr).or_default().insert((*key).into())
        {
            return self.charge(STORAGE_SLOT);
        }
        Ok(())
    }
}

/// What the bounds decide about a frame or log that is about to happen.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Admission {
    /// The trace is aborted: halt or skip it.
    Refuse,
    /// Let it run without recording it.
    Unrecorded,
    /// Let it run and record it.
    Record,
}

/// The bounds of one trace request: its limits, what it has used of them, and its first abort.
///
/// A [`GuardInspector`] and its [`SandboxGuard`] hold the same instance, so the outer execution and
/// a keyless sandbox nested in it draw on one set of budgets, and an abort raised by either stops
/// both. The `enter_*` and `admit` decisions say whether the caller's recorder sees the event.
///
/// Each field carries its own interior mutability, so a step borrows a [`RefCell`] only when there
/// is a struct-log budget to charge.
struct TraceBounds {
    ctx: TraceExecutionContext,
    active: Cell<bool>,
    steps: Cell<u64>,
    call_frames: Cell<u64>,
    logs: Cell<u64>,
    struct_log_budget: Option<RefCell<StructLogBudget>>,
    abort: OnceCell<TraceAbort>,
}

impl TraceBounds {
    /// Resets the per-transaction counters, carrying the request-wide struct-log budget, deadline,
    /// and cancel token.
    fn reset_tx(&self) {
        self.call_frames.set(0);
        self.logs.set(0);
        if let Some(budget) = &self.struct_log_budget {
            budget.borrow_mut().reset_tx();
        }
    }

    /// Ends the trace with `reason`, unless an earlier abort already has.
    fn abort_with(&self, reason: TraceAbort) {
        let _ = self.abort.set(reason);
    }

    #[inline]
    fn aborted(&self) -> bool {
        self.abort.get().is_some()
    }

    fn checkpoint(&self) -> Result<(), TraceAbort> {
        self.tripped();
        self.abort.get().cloned().map_or(Ok(()), Err)
    }

    #[inline]
    fn tripped(&self) -> bool {
        if !self.aborted() &&
            let Err(reason) = self.ctx.check_runtime()
        {
            self.abort_with(reason);
        }
        self.aborted()
    }

    #[inline]
    fn forwarding(&self) -> bool {
        self.active.get() && !self.aborted()
    }

    fn bump_cap(&self, is_log: bool) -> bool {
        let (counter, limit, abort) = if is_log {
            let l = self.ctx.limits.max_logs;
            (&self.logs, l, TraceAbort::LogLimit { limit: l })
        } else {
            let l = self.ctx.limits.max_call_frames;
            (&self.call_frames, l, TraceAbort::CallFrameLimit { limit: l })
        };
        counter.set(counter.get() + 1);
        if counter.get() > limit {
            self.abort_with(abort);
            true
        } else {
            false
        }
    }

    fn admit(&self, is_log: bool) -> Admission {
        if self.tripped() || (self.active.get() && self.bump_cap(is_log)) {
            Admission::Refuse
        } else if self.active.get() {
            Admission::Record
        } else {
            Admission::Unrecorded
        }
    }

    fn enter_interp(&self, interp: &mut Interpreter) -> bool {
        if self.tripped() {
            interp.halt(InstructionResult::OutOfGas);
            return false;
        }
        self.active.get()
    }

    /// Runs on every opcode, from every guarded inspector and the sandbox. With that many callers
    /// the compiler keeps it out of line unless forced, and the calls show in replay time.
    #[inline(always)]
    fn enter_step<CTX: ContextTr<Journal: JournalExt>>(
        &self,
        interp: &mut Interpreter,
        context: &CTX,
    ) -> bool {
        let steps = self.steps.get();
        self.steps.set(steps.wrapping_add(1));
        let check = steps & RUNTIME_CHECK_STEP_MASK == 0;
        if self.aborted() || (check && self.tripped()) {
            interp.halt(InstructionResult::OutOfGas);
            return false;
        }
        if !self.active.get() {
            return false;
        }
        if let Some(budget) = &self.struct_log_budget &&
            let Err(abort) = budget.borrow_mut().charge_step(interp, context)
        {
            self.abort_with(abort);
            interp.halt(InstructionResult::OutOfGas);
            return false;
        }
        true
    }

    /// Charges what the step just recorded, once the recorder has seen its end. Forced inline for
    /// the same reason as [`Self::enter_step`].
    #[inline(always)]
    fn leave_step<CTX: ContextTr<Journal: JournalExt>>(
        &self,
        interp: &mut Interpreter,
        context: &CTX,
    ) {
        if let Some(budget) = &self.struct_log_budget &&
            let Err(abort) = budget.borrow_mut().charge_storage_access(context)
        {
            self.abort_with(abort);
            interp.halt(InstructionResult::OutOfGas);
        }
    }

    fn enter_log(&self, interp: &mut Interpreter) -> bool {
        let admission = self.admit(true);
        if admission == Admission::Refuse {
            interp.halt(InstructionResult::OutOfGas);
        }
        admission == Admission::Record
    }
}

fn aborted_result() -> InterpreterResult {
    InterpreterResult::new(InstructionResult::OutOfGas, Bytes::new(), Gas::new(0))
}

fn aborted_call(inputs: &CallInputs) -> CallOutcome {
    CallOutcome::new(aborted_result(), inputs.return_memory_offset.clone())
}

fn aborted_create() -> CreateOutcome {
    CreateOutcome::new(aborted_result(), None)
}

/// An inspector that may record into a [`TracingInspector`] arena, the place the frames of a
/// keyless sandbox belong.
pub(super) trait TraceRecorder {
    /// The arena-backed recorder, if this inspector has one.
    fn tracing_mut(&mut self) -> Option<&mut TracingInspector>;
}

impl TraceRecorder for TracingInspector {
    fn tracing_mut(&mut self) -> Option<&mut TracingInspector> {
        Some(self)
    }
}

impl TraceRecorder for FourByteInspector {
    fn tracing_mut(&mut self) -> Option<&mut TracingInspector> {
        None
    }
}

/// Wraps any [`revm::Inspector`] to enforce per-tx frame/log caps and per-request struct-log,
/// deadline, and cancellation bounds, on the transaction and on the keyless sandbox it may run.
///
/// The sandbox is a separate EVM whose hooks never reach this inspector, so
/// [`Self::start_executor`] attaches a [`SandboxGuard`] to it, and [`Self::finish_tx`] grafts the
/// frames that one recorded into the wrapped inspector.
pub(super) struct GuardInspector<I> {
    inner: I,
    bounds: Rc<TraceBounds>,
    sandbox: Rc<RefCell<SandboxGuard>>,
}

impl<I: TraceRecorder> GuardInspector<I> {
    pub(super) fn new(
        mut inner: I,
        ctx: TraceExecutionContext,
        struct_log_opts: Option<GethDefaultTracingOptions>,
        active: bool,
    ) -> Self {
        let struct_log_budget = struct_log_opts
            .map(|o| RefCell::new(StructLogBudget::new(o, ctx.limits.max_struct_log_bytes)));
        let bounds = Rc::new(TraceBounds {
            ctx,
            active: Cell::new(active),
            steps: Cell::new(0),
            call_frames: Cell::new(0),
            logs: Cell::new(0),
            struct_log_budget,
            abort: OnceCell::new(),
        });
        let config = inner.tracing_mut().map(|tracing| *tracing.config());
        let sandbox = Rc::new(RefCell::new(SandboxGuard::new(Rc::clone(&bounds), config)));
        Self { inner, bounds, sandbox }
    }

    /// Starts a block executor over `state` with this inspector, and puts the keyless sandboxes its
    /// transactions run under the same bounds.
    pub(super) fn start_executor<'a, 'c, DB>(
        self,
        chain_config: &'c ChainConfig,
        header: &Header,
        state: &'a mut State<DB>,
        ext_envs: ExternalEnvs<WitnessExtEnvs>,
    ) -> Result<TracedExecutor<'a, 'c, DB, WitnessExtEnvs, Self>, ValidationError>
    where
        DB: alloy_evm::Database + 'a,
        I: Inspector<MegaContext<&'a mut State<DB>, WitnessExtEnvs>> + 'a,
    {
        let sandbox = Rc::clone(&self.sandbox);
        let mut executor = start_traced_executor(chain_config, header, state, ext_envs, self)?;
        executor.set_keyless_sandbox_hook(sandbox);
        Ok(executor)
    }

    /// Ends the execution of a recorded transaction: surfaces the abort that stopped it, or grafts
    /// the sandbox it ran under the outer call that started it.
    ///
    /// The graft pairs the two by that call's recorded inputs, so this runs before anything
    /// rewrites them, such as `set_transaction_gas_limit`.
    pub(super) fn finish_tx(&mut self) -> Result<(), TraceAbort> {
        self.checkpoint()?;
        if let Some(tracing) = self.inner.tracing_mut() {
            self.sandbox.borrow_mut().splice_into(tracing);
        }
        Ok(())
    }
}

impl<I> GuardInspector<I> {
    pub(super) fn activate(&mut self) {
        self.bounds.active.set(true);
    }

    /// Checks runtime bounds, runs `build` with shared access to the wrapped inspector and
    /// bounds context, and re-checks runtime bounds before returning so an aborted or expired
    /// trace never builds or returns `Ok`.
    pub(super) fn build_with<T, E: From<TraceAbort>>(
        &self,
        build: impl FnOnce(&I, &TraceExecutionContext) -> Result<T, E>,
    ) -> Result<T, E> {
        self.checkpoint()?;
        let out = build(&self.inner, &self.bounds.ctx)?;
        self.checkpoint()?;
        Ok(out)
    }

    /// Checks runtime bounds, runs `build` with mutable access to the wrapped inspector and
    /// bounds context, and re-checks runtime bounds before returning.
    pub(super) fn build_with_mut<T, E: From<TraceAbort>>(
        &mut self,
        build: impl FnOnce(&mut I, &TraceExecutionContext) -> Result<T, E>,
    ) -> Result<T, E> {
        self.checkpoint()?;
        let out = build(&mut self.inner, &self.bounds.ctx)?;
        self.checkpoint()?;
        Ok(out)
    }

    /// Replaces the inner inspector between transactions, resetting per-tx counters while carrying
    /// the request-wide struct-log budget, deadline, and cancel token.
    pub(super) fn replace_inner(&mut self, next: I) -> I {
        self.bounds.reset_tx();
        core::mem::replace(&mut self.inner, next)
    }

    pub(super) fn checkpoint(&self) -> Result<(), TraceAbort> {
        self.bounds.checkpoint()
    }
}

impl<CTX, I> Inspector<CTX> for GuardInspector<I>
where
    CTX: ContextTr<Journal: JournalExt>,
    I: Inspector<CTX>,
{
    fn initialize_interp(&mut self, interp: &mut Interpreter, context: &mut CTX) {
        if self.bounds.enter_interp(interp) {
            self.inner.initialize_interp(interp, context);
        }
    }

    fn step(&mut self, interp: &mut Interpreter, context: &mut CTX) {
        if self.bounds.enter_step(interp, context) {
            self.inner.step(interp, context);
        }
    }

    fn step_end(&mut self, interp: &mut Interpreter, context: &mut CTX) {
        if self.bounds.forwarding() {
            self.inner.step_end(interp, context);
            self.bounds.leave_step(interp, context);
        }
    }

    fn log(&mut self, context: &mut CTX, log: Log) {
        if self.bounds.admit(true) == Admission::Record {
            self.inner.log(context, log);
        }
    }

    fn log_full(&mut self, interp: &mut Interpreter, context: &mut CTX, log: Log) {
        if self.bounds.enter_log(interp) {
            self.inner.log_full(interp, context, log);
        }
    }

    fn frame_start(&mut self, ctx: &mut CTX, input: &mut FrameInput) -> Option<FrameResult> {
        self.bounds.forwarding().then(|| self.inner.frame_start(ctx, input)).flatten()
    }

    fn frame_end(&mut self, ctx: &mut CTX, input: &FrameInput, result: &mut FrameResult) {
        if self.bounds.forwarding() {
            self.inner.frame_end(ctx, input, result);
        }
    }

    fn call(&mut self, ctx: &mut CTX, inputs: &mut CallInputs) -> Option<CallOutcome> {
        let admission = self.bounds.admit(false);
        match admission {
            Admission::Refuse => Some(aborted_call(inputs)),
            Admission::Unrecorded => None,
            Admission::Record => self.inner.call(ctx, inputs),
        }
    }

    fn call_end(&mut self, ctx: &mut CTX, inputs: &CallInputs, outcome: &mut CallOutcome) {
        if self.bounds.forwarding() {
            self.inner.call_end(ctx, inputs, outcome);
        }
    }

    fn create(&mut self, ctx: &mut CTX, inputs: &mut CreateInputs) -> Option<CreateOutcome> {
        let admission = self.bounds.admit(false);
        match admission {
            Admission::Refuse => Some(aborted_create()),
            Admission::Unrecorded => None,
            Admission::Record => self.inner.create(ctx, inputs),
        }
    }

    fn create_end(&mut self, ctx: &mut CTX, inputs: &CreateInputs, outcome: &mut CreateOutcome) {
        if self.bounds.forwarding() {
            self.inner.create_end(ctx, inputs, outcome);
        }
    }

    fn selfdestruct(&mut self, contract: Address, target: Address, value: U256) {
        if self.bounds.forwarding() {
            self.inner.selfdestruct(contract, target, value);
        }
    }
}

/// Bounded blocking worker pool executing EVM traces off the Tokio async runtime.
#[derive(Clone)]
pub struct TracePool {
    pool: Arc<rayon::ThreadPool>,
    semaphore: Arc<Semaphore>,
    limits: TraceLimits,
}

impl TracePool {
    pub fn new(max_concurrent: usize, limits: TraceLimits) -> Result<Self> {
        let n = max_concurrent.max(1);
        let pool = rayon::ThreadPoolBuilder::new()
            .num_threads(n)
            .stack_size(TRACE_WORKER_STACK_SIZE)
            .thread_name(|i| format!("trace-worker-{i}"))
            .build()
            .map_err(|e| eyre::eyre!("failed to build trace worker pool: {e}"))?;
        Ok(Self { pool: Arc::new(pool), semaphore: Arc::new(Semaphore::new(n)), limits })
    }

    pub fn max_concurrent(&self) -> usize {
        self.pool.current_num_threads()
    }

    pub fn effective_timeout(&self, requested: Option<Duration>) -> Duration {
        requested.map_or(self.limits.timeout, |d| d.min(self.limits.timeout))
    }

    #[cfg(test)]
    pub fn available_permits(&self) -> usize {
        self.semaphore.available_permits()
    }

    #[cfg(test)]
    pub async fn wait_idle(&self) {
        let all = u32::try_from(self.max_concurrent()).expect("test pool size fits u32");
        drop(self.semaphore.acquire_many(all).await.expect("trace pool semaphore open"));
    }

    /// Runs a trace closure on the blocking pool, cancelling on future drop while keeping
    /// `hold_until_exit` and the worker permit alive until the blocking closure exits.
    pub async fn run<T, H, F>(
        &self,
        hold_until_exit: H,
        requested_timeout: Option<Duration>,
        f: F,
    ) -> Result<T, TraceError>
    where
        T: Send + 'static,
        H: Send + 'static,
        F: FnOnce(TraceExecutionContext) -> Result<T, TraceError> + Send + 'static,
    {
        let cancel = CancellationToken::new();
        let drop_guard = cancel.clone().drop_guard();
        let (result, cpu_ns) =
            self.run_cancellable(cancel, hold_until_exit, requested_timeout, f).await;
        drop_guard.disarm();
        crate::middleware::timing::record_off_thread_cpu(cpu_ns);
        result
    }

    /// Runs a trace closure controlled by an externally managed [`CancellationToken`], returning
    /// `(result, worker_cpu_ns)` on both success and failure.
    pub async fn run_cancellable<T, H, F>(
        &self,
        cancel: CancellationToken,
        hold_until_exit: H,
        requested_timeout: Option<Duration>,
        f: F,
    ) -> (Result<T, TraceError>, u64)
    where
        T: Send + 'static,
        H: Send + 'static,
        F: FnOnce(TraceExecutionContext) -> Result<T, TraceError> + Send + 'static,
    {
        let timeout = self.effective_timeout(requested_timeout);
        let deadline = safe_deadline(Instant::now(), timeout);
        let exec_ctx = TraceExecutionContext {
            limits: TraceLimits { timeout, ..self.limits },
            deadline,
            cancel: cancel.clone(),
        };
        let permit = tokio::select! {
            biased;
            () = cancel.cancelled() => return (Err(TraceAbort::Cancelled.into()), 0),
            res = tokio::time::timeout_at(deadline.into(), Arc::clone(&self.semaphore).acquire_owned()) => {
                match res {
                    Ok(Ok(p)) if !cancel.is_cancelled() => p,
                    Ok(Ok(_)) => return (Err(TraceAbort::Cancelled.into()), 0),
                    Ok(Err(_)) => return (Err(TraceError::Panic("trace worker pool closed".into())), 0),
                    Err(_) => return (Err(TraceAbort::Timeout { timeout }.into()), 0),
                }
            }
        };

        let span = tracing::Span::current();
        let (tx, rx) = oneshot::channel();
        let worker_ctx = exec_ctx.clone();
        self.pool.spawn(move || {
            // Drop order is reverse of declaration: exit span, release caller guard, then release
            // pool permit last so `wait_idle` observes caller guards already dropped.
            let _permit = permit;
            let _held = hold_until_exit;
            let _enter = span.enter();
            let cpu_start = crate::middleware::timing::thread_cpu_time();
            let out = std::panic::catch_unwind(std::panic::AssertUnwindSafe(move || f(worker_ctx)));
            let cpu_ns = crate::middleware::timing::thread_cpu_time()
                .saturating_sub(cpu_start)
                .as_nanos() as u64;
            let res = out.unwrap_or_else(|p| {
                let msg = p
                    .downcast_ref::<&str>()
                    .map(|s| (*s).to_owned())
                    .or_else(|| p.downcast_ref::<String>().cloned())
                    .unwrap_or_else(|| "non-string panic payload".to_owned());
                tracing::error!(panic = %msg, "Trace worker panicked");
                Err(TraceError::Panic(msg))
            });
            let _ = tx.send((res, cpu_ns));
        });

        let (result, cpu_ns) = rx.await.unwrap_or_else(|_| {
            (Err(TraceError::Panic("trace worker terminated unexpectedly".into())), 0)
        });
        match result {
            Ok(val) => match exec_ctx.check_runtime() {
                Ok(()) => (Ok(val), cpu_ns),
                Err(abort) => (Err(abort.into()), cpu_ns),
            },
            err => (err, cpu_ns),
        }
    }
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;

    use alloy_rpc_types_trace::geth::StructLog;

    use super::*;

    #[test]
    fn struct_log_budget_constants_and_timeout_parser() {
        let base =
            StructLog { op: "EQ".into(), depth: 1, refund_counter: Some(0), ..Default::default() };
        let len = |e: &StructLog| serde_json::to_vec(e).unwrap().len() as u64;
        assert_eq!(len(&base) + 1, ENTRY_BYTES);
        for n in [0u64, 1, 3] {
            let empty = u64::from(n == 0);
            let delta = |f: fn(&mut StructLog, u64)| {
                let mut e = base.clone();
                f(&mut e, n);
                len(&e) - len(&base)
            };
            assert_eq!(
                delta(|e, n| e.stack = Some(vec![U256::ZERO; n as usize])),
                STACK_FIELD + n * STACK_WORD + empty
            );
            assert_eq!(
                delta(|e, n| e.memory = Some(vec![format!("0x{:064x}", 0); n as usize])),
                MEMORY_FIELD + n * MEMORY_WORD + empty
            );
            assert_eq!(
                delta(|e, n| {
                    let s: BTreeMap<_, _> =
                        (0..n).map(|i| (B256::with_last_byte(i as u8), B256::ZERO)).collect();
                    e.storage = Some(s);
                }),
                STORAGE_FIELD + n * STORAGE_SLOT + empty
            );
            assert_eq!(
                delta(|e, n| e.return_data = Some(Bytes::from(vec![0xab; n as usize]))),
                RETURN_FIELD + n * RETURN_BYTE
            );
        }
        for (s, want) in [
            ("5s", Duration::from_secs(5)),
            ("500ms", Duration::from_millis(500)),
            ("1m30s", Duration::from_secs(90)),
            ("1.5s", Duration::from_millis(1500)),
            ("250µs", Duration::from_micros(250)),
            ("0.00000000000028h", Duration::from_nanos(1)),
        ] {
            assert_eq!(parse_trace_timeout(s).unwrap(), want, "{s}");
        }
        for bad in [
            "",
            "0s",
            "0.5ns",
            "-5s",
            "10",
            "5d",
            "1.2.3s",
            "abc",
            "+",
            "999999999999999999999999999999s",
        ] {
            assert!(parse_trace_timeout(bad).is_err(), "{bad}");
        }
        let now = Instant::now();
        assert!(safe_deadline(now, Duration::MAX) > now);
    }
}
