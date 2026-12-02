//! Per-request execution bounds for EVM tracing.
//!
//! [`GuardInspector`] wraps any [`revm::Inspector`] and enforces resource and runtime limits
//! incrementally during execution:
//! - Call/create frame count (`max_call_frames`)
//! - Emitted log count (`max_logs`)
//! - Struct-log compact-JSON lower-bound byte budget (`max_struct_log_bytes`)
//! - Per-request wall-clock deadline (`timeout`)
//! - Cooperative cancellation flag (`cancel`), tripped when the caller drops its future
//!
//! When any bound is reached, the guard halts EVM execution immediately and stops forwarding
//! hooks to the inner inspector so the caller receives a typed [`TraceAbort`] before trace
//! assembly or JSON serialization runs.

use std::{
    collections::{HashMap, HashSet},
    time::{Duration, Instant},
};

use alloy_primitives::{Address, B256, Bytes, U256};
use alloy_rpc_types_trace::geth::GethDefaultTracingOptions;
use revm::{
    Inspector, JournalEntry,
    bytecode::opcode,
    context_interface::ContextTr,
    handler::FrameResult,
    inspector::JournalExt,
    interpreter::{
        CallInputs, CallOutcome, CreateInputs, CreateOutcome, FrameInput, Gas, InstructionResult,
        Interpreter, InterpreterResult,
        interpreter_types::{InputsTr, Jumps, MemoryTr, ReturnData},
    },
    primitives::Log,
};
use tokio_util::sync::CancellationToken;

/// Default per-request trace execution timeout in seconds.
pub const DEFAULT_TRACE_TIMEOUT_SECS: u64 = 60;

/// Maximum accepted value for `--trace-timeout-secs` (24 hours).
pub const MAX_TRACE_TIMEOUT_SECS: u64 = 86_400;

/// Default maximum call/create frames recorded per transaction.
pub const DEFAULT_TRACE_MAX_CALL_FRAMES: u64 = 20_000;

/// Default maximum EVM log entries recorded per transaction.
pub const DEFAULT_TRACE_MAX_LOGS: u64 = 20_000;

/// Default maximum lower-bound compact-JSON struct-log bytes per request (64 MiB).
pub const DEFAULT_TRACE_MAX_STRUCT_LOG_BYTES: u64 = 64 * 1024 * 1024;

/// Bitmask controlling how often `step` checks the wall-clock deadline and cancel flag.
/// Checks run every 1024 EVM steps as well as on every call/create/log hook and between
/// transactions.
const RUNTIME_CHECK_STEP_MASK: u64 = 0x3FF;

// Lower bounds on the compact JSON of one `StructLog` entry, matching
// `alloy_rpc_types_trace::geth::StructLog`; pinned by
// `tests::struct_log_budget_constants_match_json`.

/// Shortest struct-log entry (`{"pc":0,"op":"EQ","gas":0,"gasCost":0,"depth":1,"refund":0}`)
/// plus its separating comma.
const ENTRY_BYTES: u64 = 60;
/// `,"stack":[]` without the trailing comma the last stack word omits.
const STACK_FIELD_BYTES: u64 = 10;
/// Shortest quoted hex stack word (`"0x0",`).
const STACK_WORD_BYTES: u64 = 6;
/// `,"memory":[]` without the trailing comma the last memory word omits.
const MEMORY_FIELD_BYTES: u64 = 11;
/// One quoted 64-hex-digit `0x`-prefixed memory word plus comma.
const MEMORY_WORD_BYTES: u64 = 69;
/// `,"storage":{}` without the trailing comma the last storage slot omits.
const STORAGE_FIELD_BYTES: u64 = 12;
/// One quoted 66-character key, colon, quoted 66-character value, and comma.
const STORAGE_SLOT_BYTES: u64 = 138;
/// `,"returnData":"0x"`.
const RETURN_DATA_FIELD_BYTES: u64 = 18;
/// Two hex characters per return-data byte.
const RETURN_DATA_BYTE_BYTES: u64 = 2;

/// Per-request and per-transaction resource and time bounds enforced during trace execution.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TraceLimits {
    /// Maximum wall-clock duration for a trace request (from request start, including fetch and
    /// worker queue wait).
    pub timeout: Duration,
    /// Maximum call/create frames recorded per transaction.
    pub max_call_frames: u64,
    /// Maximum EVM logs recorded per transaction.
    pub max_logs: u64,
    /// Maximum lower-bound compact-JSON bytes recorded by the default struct logger per request.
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

/// Reason a trace execution was halted early by [`GuardInspector`] or
/// [`crate::tracing_executor::TracePool`].
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum TraceAbort {
    /// Recorded call/create frames exceeded the configured limit.
    #[error("trace exceeded call frame limit ({limit})")]
    CallFrameLimit {
        /// Configured call-frame ceiling.
        limit: u64,
    },
    /// Recorded EVM logs exceeded the configured limit.
    #[error("trace exceeded log limit ({limit})")]
    LogLimit {
        /// Configured log ceiling.
        limit: u64,
    },
    /// Struct-logger output exceeded the configured byte budget.
    #[error(
        "trace struct logs exceeded the {limit}-byte limit; use a lighter tracer or disable \
         stack, memory, or storage capture"
    )]
    StructLogBudget {
        /// Configured struct-log byte ceiling.
        limit: u64,
    },
    /// Per-request wall-clock deadline elapsed.
    #[error("trace execution timed out after {}", format_duration(*.timeout))]
    Timeout {
        /// Configured per-request trace timeout.
        timeout: Duration,
    },
    /// Caller disconnected or cancelled the request before tracing completed.
    #[error("trace execution cancelled")]
    Cancelled,
}

fn format_duration(d: Duration) -> String {
    if d.subsec_nanos() == 0 { format!("{}s", d.as_secs()) } else { format!("{}ms", d.as_millis()) }
}

/// Parses a Go-style duration string from `GethDebugTracingOptions::timeout` (e.g. `"5s"`,
/// `"500ms"`, `"1m30s"`, `"1.5s"`).
///
/// Rejects empty, zero, negative, malformed, or overflowing durations. Callers must clamp the
/// returned duration against the server's configured maximum timeout so clients can narrow
/// their own deadline without ever extending past the server ceiling.
pub fn parse_trace_timeout(raw: &str) -> Result<Duration, String> {
    let s = raw.trim();
    if s.is_empty() {
        return Err("timeout must not be empty".to_string());
    }
    if s.starts_with('-') {
        return Err(format!("timeout must be positive: '{raw}'"));
    }
    let mut rest = s.strip_prefix('+').unwrap_or(s);
    if rest.is_empty() {
        return Err(format!("invalid timeout '{raw}'"));
    }

    let mut total_nanos: u128 = 0;
    while !rest.is_empty() {
        let num_end = rest.find(|c: char| !c.is_ascii_digit() && c != '.').unwrap_or(rest.len());
        let num_str = &rest[..num_end];
        if num_str.is_empty() || num_str == "." {
            return Err(format!("invalid timeout '{raw}'"));
        }
        rest = &rest[num_end..];

        let unit_end = rest.find(|c: char| c.is_ascii_digit() || c == '.').unwrap_or(rest.len());
        let unit = &rest[..unit_end];
        let unit_nanos: u128 = match unit {
            "ns" => 1,
            "us" | "µs" | "μs" => 1_000,
            "ms" => 1_000_000,
            "s" => 1_000_000_000,
            "m" => 60 * 1_000_000_000,
            "h" => 3_600 * 1_000_000_000,
            _ => return Err(format!("invalid timeout unit '{unit}' in '{raw}'")),
        };
        rest = &rest[unit_end..];

        let part_nanos = parse_scaled_nanos(num_str, unit_nanos)
            .ok_or_else(|| format!("invalid or overflowing timeout '{raw}'"))?;
        total_nanos = total_nanos
            .checked_add(part_nanos)
            .ok_or_else(|| format!("timeout overflow: '{raw}'"))?;
    }

    if total_nanos == 0 {
        return Err(format!("timeout must be positive: '{raw}'"));
    }
    let secs = u64::try_from(total_nanos / 1_000_000_000)
        .map_err(|_| format!("timeout overflow: '{raw}'"))?;
    let nanos = (total_nanos % 1_000_000_000) as u32;
    Ok(Duration::new(secs, nanos))
}

fn parse_scaled_nanos(num: &str, unit_nanos: u128) -> Option<u128> {
    let mut parts = num.split('.');
    let whole_str = parts.next()?;
    let frac_str = parts.next();
    if parts.next().is_some() {
        return None;
    }

    let whole: u128 = if whole_str.is_empty() { 0 } else { whole_str.parse().ok()? };
    let mut nanos = whole.checked_mul(unit_nanos)?;

    if let Some(frac) = frac_str &&
        !frac.is_empty()
    {
        // Scale fractional digits without floating-point inaccuracy (up to 9 digits).
        let mut scale: u128 = 1;
        let mut frac_val: u128 = 0;
        for ch in frac.chars().take(9) {
            let digit = ch.to_digit(10)? as u128;
            frac_val = frac_val.checked_mul(10)?.checked_add(digit)?;
            scale = scale.checked_mul(10)?;
        }
        let extra = frac_val.checked_mul(unit_nanos)? / scale;
        nanos = nanos.checked_add(extra)?;
    }

    Some(nanos)
}

/// Adds `timeout` to `base` without overflowing into an immediate past deadline.
pub fn safe_deadline(base: Instant, timeout: Duration) -> Instant {
    const FALLBACK_SECS: u64 = 365 * 86_400;
    base.checked_add(timeout)
        .or_else(|| base.checked_add(Duration::from_secs(FALLBACK_SECS)))
        .expect("monotonic clock has at least one year of headroom")
}

/// Runtime context threaded through a single trace execution: limits, deadline, and cancel token.
#[derive(Debug, Clone)]
pub struct TraceExecutionContext {
    /// Configured resource caps.
    pub limits: TraceLimits,
    /// Absolute wall-clock deadline for this trace execution.
    pub deadline: Instant,
    /// Cooperative cancellation token triggered when the caller drops its future.
    pub cancel: CancellationToken,
}

impl TraceExecutionContext {
    /// Builds an execution context with a deadline computed from `limits.timeout`.
    #[cfg(test)]
    pub fn new(limits: TraceLimits, cancel: CancellationToken) -> Self {
        let deadline = safe_deadline(Instant::now(), limits.timeout);
        Self { limits, deadline, cancel }
    }

    /// Builds an execution context with an explicit `deadline`.
    pub fn with_deadline(
        limits: TraceLimits,
        deadline: Instant,
        cancel: CancellationToken,
    ) -> Self {
        Self { limits, deadline, cancel }
    }

    /// Checks whether the trace has been cancelled or reached its wall-clock deadline.
    #[inline]
    pub fn check_runtime(&self) -> Result<(), TraceAbort> {
        if self.cancel.is_cancelled() {
            return Err(TraceAbort::Cancelled);
        }
        if Instant::now() >= self.deadline {
            return Err(TraceAbort::Timeout { timeout: self.limits.timeout });
        }
        Ok(())
    }
}

/// An `SLOAD` or `SSTORE` step in progress, whose slot is charged if it modified the journal.
#[derive(Debug)]
struct StorageAccess {
    address: Address,
    journal_len: usize,
}

/// Incremental lower-bound JSON byte counter for the default struct logger.
#[derive(Debug)]
struct StructLogBudget {
    limit: u64,
    used: u64,
    record_stack: bool,
    record_memory: bool,
    record_storage: bool,
    record_return_data: bool,
    /// Distinct storage slots recorded per contract within the current transaction.
    storage_slots: HashMap<Address, HashSet<B256>>,
    /// In-progress `SLOAD`/`SSTORE` step awaiting `step_end`.
    storage_access: Option<StorageAccess>,
}

impl StructLogBudget {
    fn new(options: &GethDefaultTracingOptions, limit: u64) -> Self {
        Self {
            limit,
            used: 0,
            record_stack: options.is_stack_enabled(),
            // Matches `TracingInspectorConfig::from_geth_config`: memory is recorded only when
            // `enableMemory` is set.
            record_memory: options.enable_memory.unwrap_or_default(),
            record_storage: options.is_storage_enabled(),
            record_return_data: options.is_return_data_enabled(),
            storage_slots: HashMap::default(),
            storage_access: None,
        }
    }

    #[inline]
    fn is_exceeded(&self) -> bool {
        self.used > self.limit
    }

    /// Clears per-transaction storage snapshot tracking while carrying spent bytes forward.
    fn start_transaction(&mut self) {
        self.storage_slots.clear();
        self.storage_access = None;
    }

    fn charge_step<CTX>(&mut self, interp: &Interpreter, context: &CTX) -> bool
    where
        CTX: ContextTr<Journal: JournalExt>,
    {
        if self.is_exceeded() {
            return false;
        }

        let mut bytes = ENTRY_BYTES;
        if self.record_stack {
            bytes = bytes.saturating_add(
                STACK_FIELD_BYTES
                    .saturating_add((interp.stack.len() as u64).saturating_mul(STACK_WORD_BYTES)),
            );
        }
        if self.record_memory {
            let words = (interp.memory.size() as u64).div_ceil(32);
            bytes = bytes.saturating_add(
                MEMORY_FIELD_BYTES.saturating_add(words.saturating_mul(MEMORY_WORD_BYTES)),
            );
        }
        if self.record_return_data {
            let len = interp.return_data.buffer().len() as u64;
            bytes = bytes.saturating_add(
                RETURN_DATA_FIELD_BYTES.saturating_add(len.saturating_mul(RETURN_DATA_BYTE_BYTES)),
            );
        }
        if self.record_storage && matches!(interp.bytecode.opcode(), opcode::SLOAD | opcode::SSTORE)
        {
            let address = interp.input.target_address();
            let slots = self.storage_slots.get(&address).map_or(0, HashSet::len) as u64;
            bytes = bytes.saturating_add(
                STORAGE_FIELD_BYTES.saturating_add(slots.saturating_mul(STORAGE_SLOT_BYTES)),
            );
            let journal_len = context.journal_ref().journal().len();
            self.storage_access = Some(StorageAccess { address, journal_len });
        }

        self.charge(bytes)
    }

    fn charge_storage_access<CTX>(&mut self, context: &CTX) -> bool
    where
        CTX: ContextTr<Journal: JournalExt>,
    {
        let Some(StorageAccess { address, journal_len }) = self.storage_access.take() else {
            return !self.is_exceeded();
        };
        let journal = context.journal_ref().journal();
        if journal.len() == journal_len {
            return !self.is_exceeded();
        }
        let key = match journal.last() {
            Some(
                JournalEntry::StorageChanged { key, .. } | JournalEntry::StorageWarmed { key, .. },
            ) => *key,
            _ => return !self.is_exceeded(),
        };
        if self.storage_slots.entry(address).or_default().insert(key.into()) {
            return self.charge(STORAGE_SLOT_BYTES);
        }
        !self.is_exceeded()
    }

    #[inline]
    fn charge(&mut self, bytes: u64) -> bool {
        self.used = self.used.saturating_add(bytes);
        !self.is_exceeded()
    }
}

/// Wraps any [`revm::Inspector`] to enforce per-request trace limits, deadline, and cancellation.
pub(super) struct GuardInspector<I> {
    inner: I,
    ctx: TraceExecutionContext,
    /// When `false` (used while replaying preceding transactions in single-tx tracing), hooks
    /// are not forwarded to `inner` and output limits are not charged, while deadline and
    /// cancellation remain active.
    active: bool,
    steps: u64,
    call_frames: u64,
    logs: u64,
    struct_log_budget: Option<StructLogBudget>,
    abort: Option<TraceAbort>,
}

impl<I> GuardInspector<I> {
    /// Creates an active guard wrapping `inner`. Pass `Some(opts)` to enable struct-log byte
    /// accounting for the default struct logger.
    pub(super) fn new(
        inner: I,
        ctx: TraceExecutionContext,
        struct_log_opts: Option<&GethDefaultTracingOptions>,
    ) -> Self {
        let struct_log_budget =
            struct_log_opts.map(|opts| StructLogBudget::new(opts, ctx.limits.max_struct_log_bytes));
        Self {
            inner,
            ctx,
            active: true,
            steps: 0,
            call_frames: 0,
            logs: 0,
            struct_log_budget,
            abort: None,
        }
    }

    /// Creates an inactive guard for replaying preceding transactions: deadline and
    /// cancellation are enforced, while `inner` recording and output caps stay paused until
    /// [`Self::activate`] is called for the target transaction.
    pub(super) fn inactive(
        inner: I,
        ctx: TraceExecutionContext,
        struct_log_opts: Option<&GethDefaultTracingOptions>,
    ) -> Self {
        let mut guard = Self::new(inner, ctx, struct_log_opts);
        guard.active = false;
        guard
    }

    /// Enables forwarding to the inner inspector and starts enforcing output limits.
    pub(super) fn activate(&mut self) {
        self.active = true;
    }

    /// Returns a shared reference to the wrapped inspector.
    pub(super) fn inner(&self) -> &I {
        &self.inner
    }

    /// Returns a mutable reference to the wrapped inspector.
    pub(super) fn inner_mut(&mut self) -> &mut I {
        &mut self.inner
    }

    /// Replaces the inner inspector between transactions in a block trace, resetting the
    /// per-transaction call-frame and log counters and per-transaction storage slot tracking
    /// while carrying the request-wide struct-log byte budget, deadline, and cancellation token
    /// forward.
    pub(super) fn replace_inner(&mut self, next: I) -> I {
        self.call_frames = 0;
        self.logs = 0;
        if let Some(budget) = &mut self.struct_log_budget {
            budget.start_transaction();
        }
        core::mem::replace(&mut self.inner, next)
    }

    /// Returns the recorded abort reason, if execution was halted early.
    pub(super) fn abort_reason(&self) -> Option<&TraceAbort> {
        self.abort.as_ref()
    }

    /// Checks whether the guard has already aborted or whether cancellation/deadline tripped
    /// before starting the next transaction.
    pub(super) fn check_before_tx(&mut self) -> Result<(), TraceAbort> {
        if let Some(reason) = &self.abort {
            return Err(reason.clone());
        }
        if let Err(reason) = self.ctx.check_runtime() {
            self.abort = Some(reason.clone());
            return Err(reason);
        }
        Ok(())
    }

    /// Records a runtime abort (cancel or deadline) if tripped, returning `true` when aborted.
    #[inline]
    fn check_runtime_or_aborted(&mut self) -> bool {
        if self.abort.is_some() {
            return true;
        }
        if let Err(reason) = self.ctx.check_runtime() {
            self.abort = Some(reason);
            return true;
        }
        false
    }
}

fn aborted_call_outcome(inputs: &CallInputs) -> CallOutcome {
    CallOutcome::new(
        InterpreterResult::new(InstructionResult::OutOfGas, Bytes::new(), Gas::new(0)),
        inputs.return_memory_offset.clone(),
    )
}

fn aborted_create_outcome() -> CreateOutcome {
    CreateOutcome::new(
        InterpreterResult::new(InstructionResult::OutOfGas, Bytes::new(), Gas::new(0)),
        None,
    )
}

impl<CTX, I> Inspector<CTX> for GuardInspector<I>
where
    CTX: ContextTr<Journal: JournalExt>,
    I: Inspector<CTX>,
{
    fn initialize_interp(&mut self, interp: &mut Interpreter, context: &mut CTX) {
        if self.check_runtime_or_aborted() {
            interp.halt(InstructionResult::OutOfGas);
            return;
        }
        if self.active {
            self.inner.initialize_interp(interp, context);
        }
    }

    fn step(&mut self, interp: &mut Interpreter, context: &mut CTX) {
        if self.abort.is_some() {
            interp.halt(InstructionResult::OutOfGas);
            return;
        }
        if (self.steps & RUNTIME_CHECK_STEP_MASK) == 0 && self.check_runtime_or_aborted() {
            interp.halt(InstructionResult::OutOfGas);
            return;
        }
        self.steps = self.steps.wrapping_add(1);
        if !self.active {
            return;
        }
        if let Some(budget) = &mut self.struct_log_budget &&
            !budget.charge_step(interp, context)
        {
            self.abort = Some(TraceAbort::StructLogBudget { limit: budget.limit });
            interp.halt(InstructionResult::OutOfGas);
            return;
        }
        self.inner.step(interp, context);
    }

    fn step_end(&mut self, interp: &mut Interpreter, context: &mut CTX) {
        if self.abort.is_some() || !self.active {
            return;
        }
        self.inner.step_end(interp, context);
        if let Some(budget) = &mut self.struct_log_budget &&
            !budget.charge_storage_access(context)
        {
            self.abort = Some(TraceAbort::StructLogBudget { limit: budget.limit });
            interp.halt(InstructionResult::OutOfGas);
        }
    }

    fn log(&mut self, context: &mut CTX, log: Log) {
        if self.check_runtime_or_aborted() || !self.active {
            return;
        }
        self.logs = self.logs.saturating_add(1);
        if self.logs > self.ctx.limits.max_logs {
            self.abort = Some(TraceAbort::LogLimit { limit: self.ctx.limits.max_logs });
            return;
        }
        self.inner.log(context, log);
    }

    fn log_full(&mut self, interp: &mut Interpreter, context: &mut CTX, log: Log) {
        if self.check_runtime_or_aborted() {
            interp.halt(InstructionResult::OutOfGas);
            return;
        }
        if !self.active {
            return;
        }
        self.logs = self.logs.saturating_add(1);
        if self.logs > self.ctx.limits.max_logs {
            self.abort = Some(TraceAbort::LogLimit { limit: self.ctx.limits.max_logs });
            interp.halt(InstructionResult::OutOfGas);
            return;
        }
        self.inner.log_full(interp, context, log);
    }

    fn frame_start(
        &mut self,
        context: &mut CTX,
        frame_input: &mut FrameInput,
    ) -> Option<FrameResult> {
        if self.abort.is_some() || !self.active {
            return None;
        }
        self.inner.frame_start(context, frame_input)
    }

    fn frame_end(
        &mut self,
        context: &mut CTX,
        frame_input: &FrameInput,
        frame_result: &mut FrameResult,
    ) {
        if self.abort.is_some() || !self.active {
            return;
        }
        self.inner.frame_end(context, frame_input, frame_result);
    }

    fn call(&mut self, context: &mut CTX, inputs: &mut CallInputs) -> Option<CallOutcome> {
        if self.check_runtime_or_aborted() {
            return Some(aborted_call_outcome(inputs));
        }
        if !self.active {
            return None;
        }
        self.call_frames = self.call_frames.saturating_add(1);
        if self.call_frames > self.ctx.limits.max_call_frames {
            self.abort =
                Some(TraceAbort::CallFrameLimit { limit: self.ctx.limits.max_call_frames });
            return Some(aborted_call_outcome(inputs));
        }
        self.inner.call(context, inputs)
    }

    fn call_end(&mut self, context: &mut CTX, inputs: &CallInputs, outcome: &mut CallOutcome) {
        if self.abort.is_some() || !self.active {
            return;
        }
        self.inner.call_end(context, inputs, outcome);
    }

    fn create(&mut self, context: &mut CTX, inputs: &mut CreateInputs) -> Option<CreateOutcome> {
        if self.check_runtime_or_aborted() {
            return Some(aborted_create_outcome());
        }
        if !self.active {
            return None;
        }
        self.call_frames = self.call_frames.saturating_add(1);
        if self.call_frames > self.ctx.limits.max_call_frames {
            self.abort =
                Some(TraceAbort::CallFrameLimit { limit: self.ctx.limits.max_call_frames });
            return Some(aborted_create_outcome());
        }
        self.inner.create(context, inputs)
    }

    fn create_end(
        &mut self,
        context: &mut CTX,
        inputs: &CreateInputs,
        outcome: &mut CreateOutcome,
    ) {
        if self.abort.is_some() || !self.active {
            return;
        }
        self.inner.create_end(context, inputs, outcome);
    }

    fn selfdestruct(&mut self, contract: Address, target: Address, value: U256) {
        if self.abort.is_some() || !self.active {
            return;
        }
        self.inner.selfdestruct(contract, target, value);
    }
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;

    use alloy_rpc_types_trace::geth::StructLog;

    use super::*;

    fn shortest_entry() -> StructLog {
        StructLog {
            pc: 0,
            op: "EQ".into(),
            gas: 0,
            gas_cost: 0,
            depth: 1,
            error: None,
            stack: None,
            return_data: None,
            memory: None,
            memory_size: None,
            storage: None,
            refund_counter: Some(0),
        }
    }

    fn json_len(entry: &StructLog) -> u64 {
        serde_json::to_vec(entry).unwrap().len() as u64
    }

    /// Pins the compact-JSON lower-bound constants against the live serde output of `StructLog`.
    #[test]
    fn struct_log_budget_constants_match_json() {
        let base = shortest_entry();
        assert_eq!(json_len(&base) + 1, ENTRY_BYTES);

        let with = |f: &dyn Fn(&mut StructLog)| {
            let mut entry = shortest_entry();
            f(&mut entry);
            json_len(&entry) - json_len(&base)
        };
        let words = |n: u64, field: u64, item: u64| field + n * item;

        for n in [0, 1, 2, 5] {
            let empty_list_comma = u64::from(n == 0);
            let stack = with(&|e| e.stack = Some(vec![U256::ZERO; n as usize]));
            assert_eq!(stack, words(n, STACK_FIELD_BYTES, STACK_WORD_BYTES) + empty_list_comma);

            let memory = with(&|e| e.memory = Some(vec![format!("0x{:064x}", 0); n as usize]));
            assert_eq!(memory, words(n, MEMORY_FIELD_BYTES, MEMORY_WORD_BYTES) + empty_list_comma);

            let slots: BTreeMap<B256, B256> =
                (0..n).map(|i| (B256::with_last_byte(i as u8), B256::ZERO)).collect();
            let storage = with(&|e| e.storage = Some(slots.clone()));
            assert_eq!(
                storage,
                words(n, STORAGE_FIELD_BYTES, STORAGE_SLOT_BYTES) + empty_list_comma
            );

            let return_data = with(&|e| e.return_data = Some(Bytes::from(vec![0xab; n as usize])));
            assert_eq!(return_data, words(n, RETURN_DATA_FIELD_BYTES, RETURN_DATA_BYTE_BYTES));
        }
    }

    #[test]
    fn parse_trace_timeout_handles_valid_and_invalid_durations() {
        assert_eq!(parse_trace_timeout("5s").unwrap(), Duration::from_secs(5));
        assert_eq!(parse_trace_timeout("500ms").unwrap(), Duration::from_millis(500));
        assert_eq!(parse_trace_timeout("1m30s").unwrap(), Duration::from_secs(90));
        assert_eq!(parse_trace_timeout("1.5s").unwrap(), Duration::from_millis(1500));
        assert_eq!(parse_trace_timeout("250us").unwrap(), Duration::from_micros(250));
        assert_eq!(parse_trace_timeout("250µs").unwrap(), Duration::from_micros(250));
        assert_eq!(parse_trace_timeout("2h").unwrap(), Duration::from_secs(7200));

        for (invalid, expected_substr) in [
            ("", "must not be empty"),
            ("   ", "must not be empty"),
            ("0s", "must be positive"),
            ("-5s", "must be positive"),
            ("10", "invalid timeout unit"),
            ("5d", "invalid timeout unit"),
            ("1.2.3s", "invalid or overflowing timeout"),
            ("abc", "invalid timeout"),
            ("+", "invalid timeout"),
            ("999999999999999999999999999999s", "invalid or overflowing timeout"),
        ] {
            let err =
                parse_trace_timeout(invalid).expect_err(&format!("'{invalid}' must be rejected"));
            assert!(
                err.contains(expected_substr),
                "input '{invalid}': expected '{expected_substr}' in '{err}'"
            );
        }
    }

    #[test]
    fn safe_deadline_never_falls_back_to_now_on_overflow() {
        let now = Instant::now();
        let deadline = safe_deadline(now, Duration::MAX);
        assert!(deadline > now, "overflow fallback must remain in the future");
    }
}
