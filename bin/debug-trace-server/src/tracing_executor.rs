//! Stateless EVM Tracing Executor for Geth (`debug_*`) and Parity (`trace_*`) RPC methods.
use alloy_consensus::Transaction;
use alloy_evm::{Evm as EvmTrait, block::BlockExecutor};
use alloy_primitives::{Address, B256, U256, hex, map::HashMap};
use alloy_rpc_types_eth::{Block, BlockTransactions, TransactionInfo};
use alloy_rpc_types_trace::{
    geth::{
        CallFrame, CallLogFrame, FourByteFrame, GethDebugBuiltInTracerType as BuiltIn,
        GethDebugTracerConfig, GethDebugTracerType, GethDebugTracingOptions, GethTrace, NoopFrame,
        TraceResult,
        call::{CallConfig, FlatCallConfig, FlatCallFrame},
        pre_state::{AccountState, PreStateConfig, PreStateFrame},
    },
    parity::{
        Action, ActionType, CallType, CreationMethod, LocalizedTransactionTrace, RewardType,
        TraceOutput,
    },
};
use op_alloy_network::TransactionResponse;
use op_alloy_rpc_types::Transaction as OpTransaction;
use revm::{
    DatabaseCommit, DatabaseRef,
    context::{TxEnv, result::ResultAndState},
    database::State,
    state::{Bytecode, EvmState},
};
use revm_inspectors::tracing::{
    FourByteInspector, MuxInspector, ParityTraceBuilder, TracingInspector, TracingInspectorConfig,
    TransactionContext, js::JsInspector,
};
use stateless_core::{
    chain_spec::ChainSpec,
    evm_database::{WitnessDatabase, WitnessExternalEnv},
    executor::{BlockExecutionEnv, ValidationError, create_block_execution_env},
    light_witness::{LightWitness, LightWitnessExecutor},
};
use tracing::{instrument, trace, warn};

use crate::raw_json::{BoundedJsonBuf, BoundedJsonError, RawJson};
pub fn extract_code_hashes(witness: &LightWitness) -> Vec<B256> {
    stateless_core::collect_code_hashes(&witness.kvs)
}
enum TracerKind {
    Call(CallConfig),
    PreState(PreStateConfig),
    FlatCall(FlatCallConfig),
    Parity,
    Default(GethDebugTracingOptions),
}
impl TracerKind {
    fn create_inspector(&self) -> TracingInspector {
        TracingInspector::new(match self {
            Self::Call(c) => TracingInspectorConfig::from_geth_call_config(c),
            Self::PreState(c) => TracingInspectorConfig::from_geth_prestate_config(c),
            Self::FlatCall(c) => TracingInspectorConfig::from_flat_call_config(c),
            Self::Parity => TracingInspectorConfig::default_parity(),
            Self::Default(o) => TracingInspectorConfig::from_geth_config(&o.config),
        })
    }
}
struct TracingEnv<'a> {
    txs: &'a [OpTransaction],
    exec: BlockExecutionEnv<WitnessExternalEnv>,
    db: WitnessDatabase<'a, LightWitnessExecutor>,
}
impl<'a> TracingEnv<'a> {
    fn new(
        spec: &ChainSpec,
        b: &'a Block<OpTransaction>,
        w: &'a LightWitnessExecutor,
        c: &'a HashMap<B256, Bytecode>,
    ) -> Result<Self, ValidationError> {
        let BlockTransactions::Full(txs) = &b.transactions else {
            return Err(ValidationError::BlockIncomplete);
        };
        let ext = WitnessExternalEnv::from_light_witness_executor(w, b.header.number)
            .map_err(ValidationError::EnvOracleConstructionFailed)?;
        Ok(Self {
            txs,
            exec: create_block_execution_env(spec, &b.header.inner, ext),
            db: WitnessDatabase { header: &b.header.inner, witness: w, contracts: c },
        })
    }
}
#[inline]
fn tx_info_at(b: &Block<OpTransaction>, tx: &OpTransaction, i: usize) -> TransactionInfo {
    TransactionInfo {
        hash: Some(tx.inner.tx_hash()),
        index: Some(i as u64),
        block_hash: Some(b.header.hash),
        block_number: Some(b.header.number),
        base_fee: b.header.base_fee_per_gas,
        block_timestamp: Some(b.header.timestamp),
    }
}
#[derive(Debug, thiserror::Error)]
pub enum TraceError {
    #[error("{0}")]
    Request(String),
    #[error(
        "response of {bytes} bytes exceeds the {max}-byte limit; use a lighter tracer, or request fewer blocks per batch"
    )]
    Oversized { bytes: usize, max: usize },
    #[error(transparent)]
    Data(#[from] ValidationError),
}
impl From<BoundedJsonError> for TraceError {
    fn from(e: BoundedJsonError) -> Self {
        match e {
            BoundedJsonError::Oversized { bytes, max } => Self::Oversized { bytes, max },
            BoundedJsonError::Serde(e) => Self::Request(format!("Serialization failed: {e}")),
        }
    }
}
fn req_err(ctx: &str, e: impl std::fmt::Debug) -> TraceError {
    TraceError::Request(format!("{ctx}: {e:?}"))
}
fn frame_err(ctx: &str, e: impl std::fmt::Debug) -> ValidationError {
    ValidationError::BlockReplayFailed(alloy_evm::block::BlockExecutionError::msg(format!(
        "{ctx}: {e:?}"
    )))
}
fn tx_fail(i: usize, h: B256, e: alloy_evm::block::BlockExecutionError) -> ValidationError {
    warn!(tx_index = i, tx_hash = %h, %e, "Transaction trace failed");
    ValidationError::BlockReplayFailed(e)
}
fn mux_inspector(cfg: &GethDebugTracerConfig) -> Result<MuxInspector, TraceError> {
    let mc =
        cfg.clone().into_mux_config().map_err(|e| req_err("invalid muxTracer tracerConfig", e))?;
    MuxInspector::try_from_config(mc).map_err(|e| req_err("invalid muxTracer tracerConfig", e))
}
fn builtin_kind(b: BuiltIn, cfg: &GethDebugTracerConfig) -> Result<TracerKind, TraceError> {
    let c = cfg.clone();
    match b {
        BuiltIn::CallTracer => c
            .into_call_config()
            .map(TracerKind::Call)
            .map_err(|e| req_err("invalid callTracer tracerConfig", e)),
        BuiltIn::PreStateTracer => c
            .into_pre_state_config()
            .map(TracerKind::PreState)
            .map_err(|e| req_err("invalid prestateTracer tracerConfig", e)),
        BuiltIn::FlatCallTracer => c
            .into_flat_call_config()
            .map(TracerKind::FlatCall)
            .map_err(|e| req_err("invalid flatCallTracer tracerConfig", e)),
        BuiltIn::Erc7562Tracer => Err(req_err("Unsupported tracer", "erc7562Tracer")),
        _ => Err(req_err("tracer takes no typed tracerConfig here", b)),
    }
}
fn js_inspector(
    code: String,
    cfg: serde_json::Value,
    info: &TransactionInfo,
) -> Result<JsInspector, TraceError> {
    let ctx = TransactionContext {
        block_hash: info.block_hash,
        tx_hash: info.hash,
        tx_index: info.index.map(|i| i as usize),
    };
    JsInspector::with_transaction_context(code, cfg, ctx)
        .map_err(|e| req_err("Failed to create JsInspector", e))
}
// Fast SIMD-hex streaming JSON writer (byte-identical to alloy-rpc-types-trace serde)
macro_rules! jkv {
    ($($fn_name:ident($v:ident: $ty:ty) => $m:ident;)*) => {
        $(#[inline] fn $fn_name(&mut self, k: &[u8], $v: $ty) { self.raw(k); self.$m($v); })*
    };
}
struct J<'a>(&'a mut Vec<u8>);
impl J<'_> {
    #[inline]
    fn raw(&mut self, b: &[u8]) {
        self.0.extend_from_slice(b);
    }
    #[inline]
    fn byte(&mut self, b: u8) {
        self.0.push(b);
    }
    #[inline]
    fn hex(&mut self, bytes: &[u8]) {
        let n = bytes.len() * 2;
        self.0.reserve(n + 4);
        self.raw(b"\"0x");
        if n > 0 {
            let s = self.0.len();
            self.0.resize(s + n, 0);
            let _ = hex::encode_to_slice(bytes, &mut self.0[s..s + n]);
        }
        self.byte(b'"');
    }
    #[inline]
    fn qty_be(&mut self, be: &[u8]) {
        let Some(first) = be.iter().position(|&b| b != 0) else { return self.raw(b"\"0x0\"") };
        let tail = &be[first..];
        let (mut buf, n) = ([0u8; 64], tail.len() * 2);
        let _ = hex::encode_to_slice(tail, &mut buf[..n]);
        let skip = usize::from(buf[0] == b'0');
        self.0.reserve(n - skip + 4);
        self.raw(b"\"0x");
        self.raw(&buf[skip..n]);
        self.byte(b'"');
    }
    #[inline]
    fn u64h(&mut self, v: u64) {
        self.qty_be(&v.to_be_bytes());
    }
    #[inline]
    fn u256h(&mut self, v: U256) {
        self.qty_be(&v.to_be_bytes::<32>());
    }
    #[inline]
    fn dec(&mut self, mut v: u64) {
        if v == 0 {
            return self.byte(b'0');
        }
        let (mut tmp, mut pos) = ([0u8; 20], 20);
        while v > 0 {
            pos -= 1;
            tmp[pos] = b'0' + (v % 10) as u8;
            v /= 10;
        }
        self.raw(&tmp[pos..]);
    }
    #[inline]
    fn str(&mut self, s: &str) {
        let b = s.as_bytes();
        if b.iter().all(|&c| c >= 0x20 && c != b'"' && c != b'\\') {
            self.0.reserve(b.len() + 2);
            self.byte(b'"');
            self.raw(b);
            self.byte(b'"');
        } else {
            let _ = serde_json::to_writer(&mut *self.0, s);
        }
    }
    #[inline]
    fn sep(&mut self, first: &mut bool, k: &[u8]) {
        if !std::mem::replace(first, false) {
            self.byte(b',');
        }
        self.raw(k);
    }
    jkv! {
        kv_hex(b: &[u8]) => hex;
        kv_u256(v: U256) => u256h;
        kv_u64(v: u64) => u64h;
        kv_dec(v: u64) => dec;
        kv_str(s: &str) => str;
    }
    #[inline]
    fn list<T>(&mut self, k: &[u8], items: &[T], mut f: impl FnMut(&mut Self, &T)) {
        self.raw(k);
        for (i, item) in items.iter().enumerate() {
            if i > 0 {
                self.byte(b',');
            }
            f(self, item);
        }
        self.byte(b']');
    }
}
macro_rules! jopt {
    ($j:expr, $f:expr, $o:expr, $k:expr, |$v:ident| $b:expr) => {
        if let Some($v) = $o {
            $j.sep(&mut $f, $k);
            $b;
        }
    };
    ($j:expr, $o:expr, |$v:ident| $b:expr) => {
        if let Some($v) = $o {
            $b;
        }
    };
}
fn write_call_log(j: &mut J<'_>, l: &CallLogFrame) {
    j.byte(b'{');
    let mut f = true;
    jopt!(j, f, l.address, b"\"address\":", |a| j.hex(a.as_slice()));
    jopt!(j, f, &l.topics, b"", |ts| j.list(b"\"topics\":[", ts, |j, t| j.hex(t.as_slice())));
    jopt!(j, f, &l.data, b"\"data\":", |d| j.hex(d.as_ref()));
    jopt!(j, f, l.position, b"\"position\":", |p| j.u64h(p));
    jopt!(j, f, l.index, b"\"index\":", |i| j.u64h(i));
    j.byte(b'}');
}
fn write_call_frame(j: &mut J<'_>, f: &CallFrame) {
    j.kv_hex(b"{\"from\":", f.from.as_slice());
    j.kv_u256(b",\"gas\":", f.gas);
    j.kv_u256(b",\"gasUsed\":", f.gas_used);
    jopt!(j, &f.to, |a| j.kv_hex(b",\"to\":", a.as_slice()));
    j.kv_hex(b",\"input\":", f.input.as_ref());
    jopt!(j, &f.output, |o| j.kv_hex(b",\"output\":", o.as_ref()));
    jopt!(j, &f.error, |e| j.kv_str(b",\"error\":", e));
    jopt!(j, &f.revert_reason, |r| j.kv_str(b",\"revertReason\":", r));
    if !f.calls.is_empty() {
        j.list(b",\"calls\":[", &f.calls, write_call_frame);
    }
    if !f.logs.is_empty() {
        j.list(b",\"logs\":[", &f.logs, write_call_log);
    }
    jopt!(j, f.value, |v| j.kv_u256(b",\"value\":", v));
    j.kv_str(b",\"type\":", &f.typ);
    j.byte(b'}');
}
fn write_account_map(j: &mut J<'_>, map: &std::collections::BTreeMap<Address, AccountState>) {
    j.byte(b'{');
    for (i, (addr, acc)) in map.iter().enumerate() {
        if i > 0 {
            j.byte(b',');
        }
        j.hex(addr.as_slice());
        j.raw(b":{");
        let mut f = true;
        jopt!(j, f, acc.balance, b"\"balance\":", |b| j.u256h(b));
        jopt!(j, f, &acc.code, b"\"code\":", |c| j.hex(c.as_ref()));
        jopt!(j, f, acc.nonce, b"\"nonce\":", |n| j.dec(n));
        if !acc.storage.is_empty() {
            j.sep(&mut f, b"\"storage\":{");
            for (ki, (k, v)) in acc.storage.iter().enumerate() {
                if ki > 0 {
                    j.byte(b',');
                }
                j.hex(k.as_slice());
                j.byte(b':');
                j.hex(v.as_slice());
            }
            j.byte(b'}');
        }
        j.byte(b'}');
    }
    j.byte(b'}');
}
fn write_prestate_frame(j: &mut J<'_>, frame: &PreStateFrame) {
    match frame {
        PreStateFrame::Default(m) => write_account_map(j, &m.0),
        PreStateFrame::Diff(d) => {
            j.raw(b"{\"post\":");
            write_account_map(j, &d.post);
            j.raw(b",\"pre\":");
            write_account_map(j, &d.pre);
            j.byte(b'}');
        }
    }
}
fn build_block_prefix(hash: B256, number: u64) -> Vec<u8> {
    let mut p = Vec::with_capacity(112);
    let mut j = J(&mut p);
    j.kv_hex(b",\"blockHash\":", hash.as_slice());
    j.kv_dec(b",\"blockNumber\":", number);
    p
}
fn write_localized_trace(j: &mut J<'_>, lt: &LocalizedTransactionTrace, pfx: &[u8]) {
    let t = &lt.trace;
    j.raw(b"{\"action\":");
    match &t.action {
        Action::Call(c) => {
            j.kv_hex(b"{\"from\":", c.from.as_slice());
            j.raw(match c.call_type {
                CallType::None => b",\"callType\":\"none",
                CallType::Call => b",\"callType\":\"call",
                CallType::CallCode => b",\"callType\":\"callcode",
                CallType::DelegateCall => b",\"callType\":\"delegatecall",
                CallType::StaticCall => b",\"callType\":\"staticcall",
                CallType::AuthCall => b",\"callType\":\"authcall",
            });
            j.kv_u64(b"\",\"gas\":", c.gas);
            j.kv_hex(b",\"input\":", c.input.as_ref());
            j.kv_hex(b",\"to\":", c.to.as_slice());
            j.kv_u256(b",\"value\":", c.value);
            j.byte(b'}');
        }
        Action::Create(c) => {
            j.kv_hex(b"{\"from\":", c.from.as_slice());
            j.kv_u64(b",\"gas\":", c.gas);
            j.kv_hex(b",\"init\":", c.init.as_ref());
            j.kv_u256(b",\"value\":", c.value);
            j.raw(match c.creation_method {
                CreationMethod::None => b",\"creationMethod\":\"none\"}",
                CreationMethod::Create => b",\"creationMethod\":\"create\"}",
                CreationMethod::Create2 => b",\"creationMethod\":\"create2\"}",
                CreationMethod::EofCreate => b",\"creationMethod\":\"eofcreate\"}",
            });
        }
        Action::Selfdestruct(s) => {
            j.kv_hex(b"{\"address\":", s.address.as_slice());
            j.kv_u256(b",\"balance\":", s.balance);
            j.kv_hex(b",\"refundAddress\":", s.refund_address.as_slice());
            j.byte(b'}');
        }
        Action::Reward(r) => {
            j.kv_hex(b"{\"author\":", r.author.as_slice());
            j.raw(match r.reward_type {
                RewardType::Block => b",\"rewardType\":\"block",
                RewardType::Uncle => b",\"rewardType\":\"uncle",
            });
            j.kv_u256(b"\",\"value\":", r.value);
            j.byte(b'}');
        }
    }
    if !pfx.is_empty() {
        j.raw(pfx);
    } else {
        jopt!(j, &lt.block_hash, |h| j.kv_hex(b",\"blockHash\":", h.as_slice()));
        jopt!(j, lt.block_number, |n| j.kv_dec(b",\"blockNumber\":", n));
    }
    jopt!(j, &t.error, |e| j.kv_str(b",\"error\":", e));
    match &t.result {
        Some(TraceOutput::Call(c)) => {
            j.kv_u64(b",\"result\":{\"gasUsed\":", c.gas_used);
            j.kv_hex(b",\"output\":", c.output.as_ref());
            j.byte(b'}');
        }
        Some(TraceOutput::Create(c)) => {
            j.kv_hex(b",\"result\":{\"address\":", c.address.as_slice());
            j.kv_hex(b",\"code\":", c.code.as_ref());
            j.kv_u64(b",\"gasUsed\":", c.gas_used);
            j.byte(b'}');
        }
        None => j.raw(b",\"result\":null"),
    }
    j.kv_dec(b",\"subtraces\":", t.subtraces as u64);
    j.list(b",\"traceAddress\":[", &t.trace_address, |j, &idx| j.dec(idx as u64));
    jopt!(j, &lt.transaction_hash, |h| j.kv_hex(b",\"transactionHash\":", h.as_slice()));
    jopt!(j, lt.transaction_position, |p| j.kv_dec(b",\"transactionPosition\":", p));
    j.raw(match t.action.kind() {
        ActionType::Call => b",\"type\":\"call\"}",
        ActionType::Create => b",\"type\":\"create\"}",
        ActionType::Selfdestruct => b",\"type\":\"suicide\"}",
        ActionType::Reward => b",\"type\":\"reward\"}",
    });
}
fn push_j(
    w: &mut BoundedJsonBuf,
    max: usize,
    f: impl FnOnce(&mut J<'_>),
) -> Result<(), TraceError> {
    w.write_bytes(|b| f(&mut J(b))).map_err(|bytes| TraceError::Oversized { bytes, max })
}
fn push_tx(
    w: &mut BoundedJsonBuf,
    max: usize,
    idx: usize,
    h: B256,
    f: impl FnOnce(&mut J<'_>),
) -> Result<(), TraceError> {
    push_j(w, max, |j| {
        if idx > 0 {
            j.byte(b',');
        }
        j.raw(b"{\"result\":");
        f(j);
        j.kv_hex(b",\"txHash\":", h.as_slice());
        j.byte(b'}');
    })
}
fn finish_buf(w: BoundedJsonBuf, max: usize) -> Result<RawJson, TraceError> {
    w.finish_array().map_err(|bytes| TraceError::Oversized { bytes, max })
}
fn build_prestate<DB: DatabaseRef>(
    insp: &TracingInspector,
    res: &ResultAndState<impl revm::context::result::HaltReasonTr>,
    cfg: &PreStateConfig,
    db: &DB,
) -> Result<PreStateFrame, ValidationError> {
    let f = insp
        .geth_builder()
        .geth_prestate_traces(res, cfg, db)
        .map_err(|e| frame_err("PreState trace failed", e))?;
    Ok(if cfg.is_diff_mode() { add_accessed_unchanged(f, &res.state, db) } else { f })
}
fn trace_block_inspector_json(
    env: &TracingEnv<'_>,
    block: &Block<OpTransaction>,
    state: &mut State<revm::database::WrapDatabaseRef<&WitnessDatabase<'_, LightWitnessExecutor>>>,
    tracer: &TracerKind,
    max: usize,
) -> Result<RawJson, TraceError> {
    let mut exec = env.exec.start_executor_with_inspector(state, tracer.create_inspector())?;
    let est = match tracer {
        TracerKind::Call(_) => 480,
        TracerKind::FlatCall(_) | TracerKind::Parity => 768,
        TracerKind::PreState(_) => 1024,
        TracerKind::Default(_) => 512,
    };
    let mut w = BoundedJsonBuf::new_array(env.txs.len().saturating_mul(est).max(64), max);
    let prefix = matches!(tracer, TracerKind::FlatCall(_) | TracerKind::Parity)
        .then(|| build_block_prefix(block.header.hash, block.header.number));
    let mut emitted = false;
    for (idx, tx) in env.txs.iter().enumerate() {
        let h = tx.inner.tx_hash();
        let res = exec
            .run_transaction(&tx.inner.inner)
            .map_err(|e| tx_fail(idx, h, e))?
            .inner
            .result_and_state;
        let gas = tx.inner.gas_limit();
        match tracer {
            TracerKind::Call(cfg) => {
                let insp = exec.inspector_mut();
                insp.set_transaction_gas_limit(gas);
                let frame = insp.geth_builder().geth_call_traces(*cfg, res.result.tx_gas_used());
                insp.fuse();
                push_tx(&mut w, max, idx, h, |j| write_call_frame(j, &frame))?;
            }
            TracerKind::PreState(cfg) => {
                exec.inspector_mut().set_transaction_gas_limit(gas);
                let frame = build_prestate(exec.inspector(), &res, cfg, exec.evm.db())?;
                exec.inspector_mut().fuse();
                push_tx(&mut w, max, idx, h, |j| write_prestate_frame(j, &frame))?;
            }
            TracerKind::FlatCall(_) | TracerKind::Parity => {
                let flat = matches!(tracer, TracerKind::FlatCall(_));
                let insp = exec.inspector_mut();
                if flat {
                    insp.set_transaction_gas_limit(gas);
                }
                let (cfg, nodes) = (*insp.config(), core::mem::take(insp.traces_mut().nodes_mut()));
                insp.fuse();
                let pfx = prefix.as_deref().unwrap_or(&[]);
                if flat {
                    push_j(&mut w, max, |j| {
                        if idx > 0 {
                            j.byte(b',');
                        }
                        j.raw(b"{\"result\":[");
                    })?;
                }
                for (i, lt) in ParityTraceBuilder::new(nodes, None, cfg)
                    .into_localized_transaction_traces_iter(tx_info_at(block, tx, idx))
                    .enumerate()
                {
                    push_j(&mut w, max, |j| {
                        if if flat { i > 0 } else { emitted } {
                            j.byte(b',');
                        }
                        emitted = true;
                        write_localized_trace(j, &lt, pfx);
                    })?;
                }
                if flat {
                    push_j(&mut w, max, |j| {
                        j.kv_hex(b"],\"txHash\":", h.as_slice());
                        j.byte(b'}');
                    })?;
                }
            }
            TracerKind::Default(opts) => {
                let out = res.result.output().cloned().unwrap_or_default();
                let insp = exec.inspector_mut();
                insp.set_transaction_gas_limit(gas);
                let f = insp.geth_builder().geth_traces(res.result.tx_gas_used(), out, opts.config);
                insp.fuse();
                w.write_serde_item(
                    idx,
                    &TraceResult::Success { result: f.into(), tx_hash: Some(h) },
                )?;
            }
        }
        exec.evm.db_mut().commit(res.state);
    }
    finish_buf(w, max)
}
macro_rules! trace_custom_block {
    ($env:expr, $state:expr, $max:expr, $est:expr, $init:expr, |$e:ident, $i:ident, $tx:ident, $r:ident| $mk:expr) => {{
        let mut $e = $env.exec.start_executor_with_inspector($state, $init)?;
        let mut w = BoundedJsonBuf::new_array($env.txs.len() * $est + 2, $max);
        for ($i, $tx) in $env.txs.iter().enumerate() {
            let h = $tx.inner.tx_hash();
            let res = $e
                .run_transaction(&$tx.inner.inner)
                .map_err(|e| tx_fail($i, h, e))?
                .inner
                .result_and_state;
            let $r = &res;
            let result: GethTrace = ($mk as Result<GethTrace, TraceError>)?;
            $e.evm.db_mut().commit(res.state);
            w.write_serde_item($i, &TraceResult::Success { result, tx_hash: Some(h) })?;
        }
        finish_buf(w, $max)
    }};
}
#[instrument(skip_all, name = "trace_block", fields(block_number = block.header.number, block_hash = %block.header.hash))]
pub fn trace_block_json(
    chain_spec: &ChainSpec,
    block: &Block<OpTransaction>,
    witness: &LightWitnessExecutor,
    contracts: &HashMap<B256, Bytecode>,
    opts: GethDebugTracingOptions,
    max: usize,
) -> Result<RawJson, TraceError> {
    let env = TracingEnv::new(chain_spec, block, witness, contracts)?;
    trace!(tx_count = env.txs.len(), "Starting block trace");
    let mut state = State::builder().with_database_ref(&env.db).build();
    let Some(tracer) = &opts.tracer else {
        return trace_block_inspector_json(&env, block, &mut state, &TracerKind::Default(opts), max);
    };
    let cfg = &opts.tracer_config;
    match tracer {
        GethDebugTracerType::BuiltInTracer(BuiltIn::NoopTracer) => {
            let mut w = BoundedJsonBuf::new_array(env.txs.len() * 96 + 2, max);
            for (i, tx) in env.txs.iter().enumerate() {
                push_tx(&mut w, max, i, tx.inner.tx_hash(), |j| j.raw(b"{}"))?;
            }
            finish_buf(w, max)
        }
        GethDebugTracerType::BuiltInTracer(
            b @ (BuiltIn::CallTracer |
            BuiltIn::PreStateTracer |
            BuiltIn::FlatCallTracer |
            BuiltIn::Erc7562Tracer),
        ) => trace_block_inspector_json(&env, block, &mut state, &builtin_kind(*b, cfg)?, max),
        GethDebugTracerType::BuiltInTracer(BuiltIn::FourByteTracer) => {
            trace_custom_block!(
                env,
                &mut state,
                max,
                128,
                FourByteInspector::default(),
                |e, _i, _tx, _r| {
                    let f = FourByteFrame::from(e.inspector());
                    *e.inspector_mut() = FourByteInspector::default();
                    Ok(f.into())
                }
            )
        }
        GethDebugTracerType::BuiltInTracer(BuiltIn::MuxTracer) => {
            let insp = mux_inspector(cfg)?;
            let tpl = insp.clone();
            trace_custom_block!(env, &mut state, max, 512, insp, |e, i, tx, res| {
                let f = e
                    .inspector()
                    .try_into_mux_frame(res, e.evm.db(), tx_info_at(block, tx, i))
                    .map_err(|err| frame_err("MuxFrame creation failed", err))?;
                *e.inspector_mut() = tpl.clone();
                Ok(f.into())
            })
        }
        GethDebugTracerType::JsTracer(code) => {
            let cfg_json = cfg.clone().into_json();
            let mut w = BoundedJsonBuf::new_array(env.txs.len() * 256 + 2, max);
            if env.txs.is_empty() {
                return finish_buf(w, max);
            }
            let mut exec = env.exec.start_executor_with_inspector(
                &mut state,
                js_inspector(code.clone(), cfg_json.clone(), &tx_info_at(block, &env.txs[0], 0))?,
            )?;
            for (i, tx) in env.txs.iter().enumerate() {
                let h = tx.inner.tx_hash();
                if i > 0 {
                    match js_inspector(code.clone(), cfg_json.clone(), &tx_info_at(block, tx, i)) {
                        Ok(insp) => *exec.inspector_mut() = insp,
                        Err(e) => {
                            w.write_serde_item(
                                i,
                                &TraceResult::Error { error: e.to_string(), tx_hash: Some(h) },
                            )?;
                            continue;
                        }
                    }
                }
                let res = exec
                    .run_transaction(&tx.inner.inner)
                    .map_err(|e| tx_fail(i, h, e))?
                    .inner
                    .result_and_state;
                let changes = res.state.clone();
                let (db, js, _) = EvmTrait::components_mut(&mut exec.evm);
                let entry =
                    match js.json_result(res, &TxEnv::default(), &env.exec.evm_env.block_env, &*db)
                    {
                        Ok(v) => {
                            TraceResult::Success { result: GethTrace::JS(v), tx_hash: Some(h) }
                        }
                        Err(e) => TraceResult::Error {
                            error: format!("JS tracer execution failed: {e:?}"),
                            tx_hash: Some(h),
                        },
                    };
                exec.evm.db_mut().commit(changes);
                w.write_serde_item(i, &entry)?;
            }
            finish_buf(w, max)
        }
    }
}
#[instrument(skip_all, name = "parity_trace_block_light", fields(block_number = block.header.number))]
pub fn parity_trace_block_json(
    chain_spec: &ChainSpec,
    block: &Block<OpTransaction>,
    witness: &LightWitnessExecutor,
    contracts: &HashMap<B256, Bytecode>,
    max: usize,
) -> Result<RawJson, TraceError> {
    let env = TracingEnv::new(chain_spec, block, witness, contracts)?;
    let mut state = State::builder().with_database_ref(&env.db).build();
    trace_block_inspector_json(&env, block, &mut state, &TracerKind::Parity, max)
}
macro_rules! replay_target_tx {
    ($env:expr, $state:expr, $idx:expr, $target:expr, $init:expr, $swap:expr) => {{
        let mut exec = $env.exec.start_executor_with_inspector($state, $init)?;
        for tx in $env.txs.iter().take($idx) {
            exec.execute_transaction(&tx.inner.inner)
                .map_err(ValidationError::BlockReplayFailed)?;
        }
        *exec.inspector_mut() = $swap;
        let res = exec
            .run_transaction(&$target.inner.inner)
            .map_err(ValidationError::BlockReplayFailed)?
            .inner
            .result_and_state;
        (exec, res)
    }};
}
#[instrument(skip_all, name = "trace_tx", fields(block_number = block.header.number, tx_index))]
pub fn trace_transaction(
    chain_spec: &ChainSpec,
    block: &Block<OpTransaction>,
    tx_index: usize,
    witness: &LightWitnessExecutor,
    contracts: &HashMap<B256, Bytecode>,
    opts: GethDebugTracingOptions,
) -> Result<GethTrace, TraceError> {
    let env = TracingEnv::new(chain_spec, block, witness, contracts)?;
    let target = env.txs.get(tx_index).ok_or(ValidationError::BlockIncomplete)?;
    let mut state = State::builder().with_database_ref(&env.db).build();
    let info = tx_info_at(block, target, tx_index);
    let kind = match &opts.tracer {
        None => Some(TracerKind::Default(opts.clone())),
        Some(GethDebugTracerType::BuiltInTracer(BuiltIn::NoopTracer)) => {
            return Ok(GethTrace::NoopTracer(NoopFrame::default()))
        }
        Some(GethDebugTracerType::BuiltInTracer(
            b @ (BuiltIn::CallTracer |
            BuiltIn::PreStateTracer |
            BuiltIn::FlatCallTracer |
            BuiltIn::Erc7562Tracer),
        )) => Some(builtin_kind(*b, &opts.tracer_config)?),
        _ => None,
    };
    if let Some(tracer) = kind {
        let (mut e, res) = replay_target_tx!(
            env,
            &mut state,
            tx_index,
            target,
            TracingInspector::new(TracingInspectorConfig::none()),
            tracer.create_inspector()
        );
        e.inspector_mut().set_transaction_gas_limit(target.inner.gas_limit());
        return Ok(match tracer {
            TracerKind::Call(c) => e
                .inspector_mut()
                .geth_builder()
                .geth_call_traces(c, res.result.tx_gas_used())
                .into(),
            TracerKind::PreState(c) => build_prestate(e.inspector(), &res, &c, e.evm.db())?.into(),
            TracerKind::FlatCall(_) | TracerKind::Parity => {
                let insp = e.inspector_mut();
                let (cfg, nodes) = (*insp.config(), core::mem::take(insp.traces_mut().nodes_mut()));
                let f: FlatCallFrame = ParityTraceBuilder::new(nodes, None, cfg)
                    .into_localized_transaction_traces(info);
                f.into()
            }
            TracerKind::Default(o) => {
                let out = res.result.output().cloned().unwrap_or_default();
                e.inspector_mut()
                    .geth_builder()
                    .geth_traces(res.result.tx_gas_used(), out, o.config)
                    .into()
            }
        });
    }
    match opts.tracer.as_ref().expect("handled None") {
        GethDebugTracerType::BuiltInTracer(BuiltIn::FourByteTracer) => {
            let (e, _) = replay_target_tx!(
                env,
                &mut state,
                tx_index,
                target,
                FourByteInspector::default(),
                FourByteInspector::default()
            );
            Ok(FourByteFrame::from(e.inspector()).into())
        }
        GethDebugTracerType::BuiltInTracer(BuiltIn::MuxTracer) => {
            let insp = mux_inspector(&opts.tracer_config)?;
            let (e, res) = replay_target_tx!(env, &mut state, tx_index, target, insp.clone(), insp);
            e.inspector()
                .try_into_mux_frame(&res, e.evm.db(), info)
                .map(Into::into)
                .map_err(|e| frame_err("MuxFrame creation failed", e).into())
        }
        GethDebugTracerType::JsTracer(code) => {
            let cfg = opts.tracer_config.into_json();
            let (mut e, res) = replay_target_tx!(
                env,
                &mut state,
                tx_index,
                target,
                js_inspector(code.clone(), cfg.clone(), &info)?,
                js_inspector(code.clone(), cfg, &info)?
            );
            let (db, js, _) = EvmTrait::components_mut(&mut e.evm);
            js.json_result(res, &TxEnv::default(), &env.exec.evm_env.block_env, &*db)
                .map(GethTrace::JS)
                .map_err(|e| req_err("JS tracer execution failed", e))
        }
        _ => unreachable!(),
    }
}
#[instrument(skip_all, name = "parity_trace_tx_light", fields(block_number = block.header.number, tx_index))]
pub fn parity_trace_transaction(
    chain_spec: &ChainSpec,
    block: &Block<OpTransaction>,
    tx_index: usize,
    witness: &LightWitnessExecutor,
    contracts: &HashMap<B256, Bytecode>,
) -> Result<Vec<LocalizedTransactionTrace>, TraceError> {
    let env = TracingEnv::new(chain_spec, block, witness, contracts)?;
    let target = env.txs.get(tx_index).ok_or(ValidationError::BlockIncomplete)?;
    let mut state = State::builder().with_database_ref(&env.db).build();
    let cfg = TracingInspectorConfig::default_parity();
    let (mut exec, _) = replay_target_tx!(
        env,
        &mut state,
        tx_index,
        target,
        TracingInspector::new(TracingInspectorConfig::none()),
        TracingInspector::new(cfg)
    );
    let nodes = core::mem::take(exec.inspector_mut().traces_mut().nodes_mut());
    Ok(ParityTraceBuilder::new(nodes, None, cfg)
        .into_localized_transaction_traces(tx_info_at(block, target, tx_index)))
}
fn add_accessed_unchanged<DB: DatabaseRef>(
    frame: PreStateFrame,
    changes: &EvmState,
    db: &DB,
) -> PreStateFrame {
    let PreStateFrame::Diff(mut diff) = frame else { return frame };
    for (addr, acc) in changes {
        if !acc.is_touched() || diff.pre.contains_key(addr) || diff.post.contains_key(addr) {
            continue;
        }
        if let Ok(Some(i)) = db.basic_ref(*addr) {
            diff.pre.insert(
                *addr,
                AccountState::from_account_info(
                    i.nonce,
                    i.balance,
                    i.code.as_ref().map(|c| c.original_bytes()),
                ),
            );
            diff.post.insert(*addr, AccountState::default());
        }
    }
    PreStateFrame::Diff(diff)
}

#[cfg(test)]
mod tests {
    use serde_json::json;
    use stateless_test_utils::fixtures::TestFixtures;

    use super::*;
    use crate::data_provider::{BlockData, test_support::fixture_block_data};
    fn builtin(t: BuiltIn, cfg: Option<serde_json::Value>) -> GethDebugTracingOptions {
        GethDebugTracingOptions {
            tracer: Some(GethDebugTracerType::BuiltInTracer(t)),
            tracer_config: GethDebugTracerConfig(cfg.unwrap_or_default()),
            ..Default::default()
        }
    }
    #[test]
    fn error_discrimination_and_malformed_tracer_configs() {
        let sp = ChainSpec::from_genesis(TestFixtures::synthetic_shared().load_genesis().unwrap());
        let BlockData { block: b, witness: w, contracts: c } = fixture_block_data();
        let empty = HashMap::default();
        assert!(matches!(
            trace_block_json(&sp, &b, &w, &empty, Default::default(), usize::MAX),
            Err(TraceError::Data(_))
        ));
        for (t, cfg) in [
            (BuiltIn::CallTracer, json!({"onlyTopCall": "yes"})),
            (BuiltIn::PreStateTracer, json!({"diffMode": "yes"})),
            (BuiltIn::FlatCallTracer, json!({"convertParityErrors": "yes"})),
            (BuiltIn::MuxTracer, json!({"notATracer": {}})),
        ] {
            let o = builtin(t, Some(cfg));
            assert!(
                matches!(trace_block_json(&sp, &b, &w, &c, o.clone(), usize::MAX), Err(TraceError::Request(m)) if m.contains("tracerConfig"))
            );
            assert!(
                matches!(trace_transaction(&sp, &b, 0, &w, &c, o), Err(TraceError::Request(m)) if m.contains("tracerConfig"))
            );
        }
        trace_block_json(
            &sp,
            &b,
            &w,
            &c,
            builtin(BuiltIn::CallTracer, Some(json!({"onlyTopCall": true}))),
            usize::MAX,
        )
        .unwrap();
    }
    #[test]
    fn streaming_json_and_single_tx_match_serde_byte_for_byte() {
        let opts_list = [
            GethDebugTracingOptions::default(),
            builtin(BuiltIn::CallTracer, None),
            builtin(BuiltIn::CallTracer, Some(json!({"withLog": true}))),
            builtin(BuiltIn::CallTracer, Some(json!({"onlyTopCall": true}))),
            builtin(BuiltIn::PreStateTracer, None),
            builtin(BuiltIn::PreStateTracer, Some(json!({"diffMode": true}))),
            builtin(BuiltIn::FlatCallTracer, None),
            builtin(BuiltIn::FourByteTracer, None),
            builtin(BuiltIn::NoopTracer, None),
        ];
        let mut compared = 0usize;
        for fx in [TestFixtures::synthetic_shared(), TestFixtures::mainnet_shared()] {
            let sp = ChainSpec::from_genesis(fx.load_genesis().unwrap());
            let cs: HashMap<B256, Bytecode> =
                fx.contracts.iter().map(|(h, c)| (*h, c.clone())).collect();
            for (num, hash) in fx.paired_blocks() {
                let blk = &fx.blocks[&hash];
                let w = LightWitnessExecutor::from(LightWitness::from(&fx.salt_witnesses[&hash]));
                let BlockTransactions::Full(txs) = &blk.transactions else { continue };
                let mut idxs: Vec<usize> = if txs.len() <= 20 {
                    (0..txs.len()).collect()
                } else {
                    vec![0, 1, txs.len() / 2, txs.len() - 1]
                };
                idxs.sort_unstable();
                idxs.dedup();
                for opts in &opts_list {
                    if opts.tracer.is_none() && blk.header.gas_used > 2_000_000 {
                        continue;
                    }
                    let s = trace_block_json(&sp, blk, &w, &cs, opts.clone(), usize::MAX).unwrap();
                    let tx_r = |i: usize| TraceResult::Success {
                        result: trace_transaction(&sp, blk, i, &w, &cs, opts.clone()).unwrap(),
                        tx_hash: Some(txs[i].inner.tx_hash()),
                    };
                    if idxs.len() == txs.len() {
                        assert_eq!(
                            s.as_str(),
                            serde_json::to_string(&(0..txs.len()).map(tx_r).collect::<Vec<_>>())
                                .unwrap(),
                            "block {num}"
                        );
                    } else {
                        let els: Vec<Box<serde_json::value::RawValue>> =
                            serde_json::from_str(s.as_str()).unwrap();
                        assert_eq!(els.len(), txs.len());
                        for &i in &idxs {
                            assert_eq!(
                                els[i].get(),
                                serde_json::to_string(&tx_r(i)).unwrap(),
                                "block {num} tx {i}"
                            );
                        }
                    }
                    compared += idxs.len();
                }
                let spj = parity_trace_block_json(&sp, blk, &w, &cs, usize::MAX).unwrap();
                if idxs.len() == txs.len() {
                    let exp: Vec<_> = (0..txs.len())
                        .flat_map(|i| parity_trace_transaction(&sp, blk, i, &w, &cs).unwrap())
                        .collect();
                    assert_eq!(
                        spj.as_str(),
                        serde_json::to_string(&exp).unwrap(),
                        "block {num} parity"
                    );
                } else {
                    let all: Vec<serde_json::Value> = serde_json::from_str(spj.as_str()).unwrap();
                    for &i in &idxs {
                        let exp = serde_json::to_value(
                            parity_trace_transaction(&sp, blk, i, &w, &cs).unwrap(),
                        )
                        .unwrap();
                        let act: Vec<_> = all
                            .iter()
                            .filter(|v| v["transactionPosition"].as_u64() == Some(i as u64))
                            .cloned()
                            .collect();
                        assert_eq!(serde_json::Value::Array(act), exp, "block {num} tx {i} parity");
                    }
                }
                compared += idxs.len();
            }
        }
        assert!(compared > 0);
    }
}
