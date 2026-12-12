//! Direct HTTP/1.1 JSON-RPC client with multi-endpoint rotation, failover, concurrency caps,
//! deadlines, and fused parallel block parsing + integrity verification.
mod fast_json;
use std::{
    collections::HashMap,
    pin::Pin,
    sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    },
    time::{Duration, Instant},
};

use alloy_primitives::{B256, Bytes, U64};
use alloy_rpc_types_eth::{Block, BlockId, BlockNumberOrTag, Header};
use bytes::Bytes as RawBytes;
use eyre::{Context, Result, ensure, eyre};
use fast_json::{extract_header_number_and_hash, extract_rpc_result, extract_rpc_result_str};
pub use fast_json::{parse_block_header_only, parse_block_json, parse_block_json_serial};
use futures::future;
use op_alloy_rpc_types::Transaction;
use reqwest::header::{CONTENT_TYPE, HeaderMap, HeaderValue};
use revm::state::Bytecode;
use salt::SaltWitness;
use serde::{Deserialize, Serialize};
use stateless_core::{LightWitness, LightWitnessExecutor, withdrawals::MptWitness};
use tokio::sync::Semaphore;
use tracing::{instrument, trace, warn};

use crate::{
    BackoffPolicy,
    metrics::{RpcAttemptOutcome, RpcMethod, RpcMetrics},
    witness_encoding::{
        decode_witness_response, decode_witness_response_executor, decode_witness_response_light,
    },
    witness_size::WitnessSizeBreakdown,
};
const BLOCKING_PARSE_THRESHOLD: usize = 64 * 1024;
const MIN_RESERVE_HALF_ATTEMPT: Duration = Duration::from_millis(25);
type BoxFuture<T> = Pin<Box<dyn std::future::Future<Output = T> + Send + 'static>>;
type DeadlineResult<T> = std::result::Result<T, RpcDeadlineExceeded>;
#[derive(Debug, thiserror::Error)]
#[error("RPC call for {} exceeded deadline after {elapsed:?}", self.method.as_str())]
pub struct RpcDeadlineExceeded {
    pub method: RpcMethod,
    pub elapsed: Duration,
}
#[derive(Clone)]
pub struct RpcClientConfig {
    pub skip_block_verification: bool,
    pub metrics: Option<Arc<dyn RpcMetrics>>,
    pub data_max_concurrent_requests: Option<usize>,
    pub witness_max_concurrent_requests: Option<usize>,
    pub rpc_retry: BackoffPolicy,
    pub per_attempt_timeout: Duration,
    pub witness_per_attempt_timeout: Option<Duration>,
    pub connect_timeout: Duration,
}
impl Default for RpcClientConfig {
    fn default() -> Self {
        Self {
            skip_block_verification: false,
            metrics: None,
            data_max_concurrent_requests: None,
            witness_max_concurrent_requests: None,
            rpc_retry: BackoffPolicy::new(Duration::from_millis(500), Duration::from_secs(30)),
            per_attempt_timeout: Duration::from_secs(20),
            witness_per_attempt_timeout: None,
            connect_timeout: Duration::from_secs(3),
        }
    }
}
impl std::fmt::Debug for RpcClientConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RpcClientConfig")
            .field("skip_block_verification", &self.skip_block_verification)
            .field("metrics", &self.metrics.is_some())
            .field("per_attempt_timeout", &self.per_attempt_timeout)
            .finish_non_exhaustive()
    }
}
impl RpcClientConfig {
    pub fn validator() -> Self {
        Self { skip_block_verification: false, ..Default::default() }
    }
    pub fn trace_server() -> Self {
        Self { skip_block_verification: true, ..Default::default() }
    }
    pub fn with_metrics(mut self, metrics: Arc<dyn RpcMetrics>) -> Self {
        self.metrics = Some(metrics);
        self
    }
}
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct WitnessRequestKeys {
    pub block_number: U64,
    pub block_hash: B256,
}
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct BlockRef {
    pub block_number: U64,
    pub block_hash: B256,
}
impl BlockRef {
    pub fn new(number: u64, hash: B256) -> Self {
        Self { block_number: U64::from(number), block_hash: hash }
    }
}
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SetValidatedChainResponse {
    pub accepted: bool,
    pub anchor: Option<BlockRef>,
    pub validated: Option<BlockRef>,
}
#[derive(Debug, thiserror::Error)]
pub enum WitnessFetchError {
    #[error("witness fetch skip={skip} leaves none of {configured} configured providers")]
    NoProviderInRange { skip: usize, configured: usize },
    #[error(transparent)]
    Deadline(#[from] RpcDeadlineExceeded),
}
#[derive(Debug, thiserror::Error)]
pub enum CodeFetchError {
    #[error(
        "RPC provider returned bytecode with unexpected codehash: expected {requested:?}, got {actual:?}"
    )]
    VerificationFailure { requested: B256, actual: B256 },
    #[error(transparent)]
    Deadline(#[from] RpcDeadlineExceeded),
}
#[derive(Debug, Clone)]
struct RpcEndpoint {
    http: reqwest::Client,
    url: reqwest::Url,
}
impl RpcEndpoint {
    fn parse(http: reqwest::Client, raw: &str, ctx: &'static str) -> Result<Self> {
        Ok(Self { http, url: raw.parse().context(ctx)? })
    }
    async fn post_raw(&self, body: RawBytes) -> Result<RawBytes> {
        let resp = self
            .http
            .post(self.url.clone())
            .body(body)
            .send()
            .await
            .map_err(|e| eyre!("HTTP transport error: {e}"))?;
        let status = resp.status();
        let bytes = resp.bytes().await.map_err(|e| eyre!("HTTP body error: {e}"))?;
        ensure!(
            status.is_success(),
            "HTTP {status}: {}",
            String::from_utf8_lossy(&bytes[..bytes.len().min(200)])
        );
        Ok(bytes)
    }
    async fn post_json<P: Serialize, R: serde::de::DeserializeOwned>(
        &self,
        m: &str,
        p: &P,
    ) -> Result<R> {
        let raw = self.post_raw(encode_rpc_req(m, p)?).await?;
        serde_json::from_slice(extract_rpc_result(&raw)?.unwrap_or(b"null"))
            .map_err(|e| eyre!("{m} decode failed: {e}"))
    }
}
fn encode_rpc_req<P: Serialize>(method: &str, params: &P) -> Result<RawBytes> {
    let mut buf = Vec::with_capacity(128);
    buf.extend_from_slice(br#"{"jsonrpc":"2.0","id":1,"method":""#);
    buf.extend_from_slice(method.as_bytes());
    buf.extend_from_slice(br#"","params":"#);
    serde_json::to_writer(&mut buf, params)?;
    buf.push(b'}');
    Ok(RawBytes::from(buf))
}
fn encode_block_req(id: BlockId, full: bool) -> Result<RawBytes> {
    match id {
        BlockId::Hash(h) => encode_rpc_req("eth_getBlockByHash", &(h.block_hash, full)),
        BlockId::Number(tag) => encode_rpc_req("eth_getBlockByNumber", &(tag, full)),
    }
}
fn verify_block_id(id: BlockId, num: u64, hash: B256, kind: &str) -> Result<()> {
    match id {
        BlockId::Number(BlockNumberOrTag::Number(n)) => {
            ensure!(num == n, "{kind} number mismatch: requested {n}, got {num}")
        }
        BlockId::Hash(h) => ensure!(
            hash == h.block_hash,
            "{kind} hash mismatch: requested {:?}, got {hash:?}",
            h.block_hash
        ),
        _ => {}
    }
    Ok(())
}
/// Multi-endpoint HTTP/1.1 JSON-RPC client for blocks, headers, bytecodes, and witnesses.
#[derive(Debug, Clone)]
pub struct RpcClient {
    data_providers: Vec<RpcEndpoint>,
    data_provider_labels: Vec<Arc<str>>,
    data_rr_counter: Arc<AtomicUsize>,
    witness_providers: Vec<RpcEndpoint>,
    witness_provider_labels: Vec<Arc<str>>,
    report_provider: Option<RpcEndpoint>,
    report_provider_label: Option<Arc<str>>,
    config: RpcClientConfig,
    data_concurrency: Arc<Semaphore>,
    witness_concurrency: Arc<Semaphore>,
}
macro_rules! no_deadline_wrappers {
    ($($fn_name:ident($($arg:ident: $ty:ty),*) -> $ret:ty => $target:ident;)*) => {
        $(
            pub async fn $fn_name(&self, $($arg: $ty),*) -> $ret {
                self.$target($($arg,)* None).await.expect("None deadline")
            }
        )*
    };
}
impl RpcClient {
    pub fn new(data_apis: &[&str], witness_apis: &[&str]) -> Result<Self> {
        Self::new_with_config(data_apis, witness_apis, RpcClientConfig::default(), None)
    }
    pub fn new_with_config(
        data_apis: &[&str],
        witness_apis: &[&str],
        config: RpcClientConfig,
        report_api: Option<&str>,
    ) -> Result<Self> {
        ensure!(!data_apis.is_empty(), "At least one data API URL must be provided");
        ensure!(!witness_apis.is_empty(), "At least one witness API URL must be provided");
        let mut hdrs = HeaderMap::new();
        hdrs.insert(CONTENT_TYPE, HeaderValue::from_static("application/json"));
        let http = reqwest::Client::builder()
            .default_headers(hdrs)
            .connect_timeout(config.connect_timeout)
            .http1_only()
            .tcp_nodelay(true)
            .pool_max_idle_per_host(128)
            .build()
            .context("Failed to build HTTP client")?;
        let parse_all = |urls: &[&str], ctx: &'static str| -> Result<(Vec<_>, Vec<_>)> {
            let eps = urls
                .iter()
                .map(|u| RpcEndpoint::parse(http.clone(), u, ctx))
                .collect::<Result<_>>()?;
            Ok((eps, urls.iter().enumerate().map(|(i, u)| endpoint_label(u, i)).collect()))
        };
        let (data_providers, data_provider_labels) =
            parse_all(data_apis, "Failed to parse data API URL")?;
        let (witness_providers, witness_provider_labels) =
            parse_all(witness_apis, "Failed to parse witness API URL")?;
        let report_provider = report_api
            .map(|u| RpcEndpoint::parse(http.clone(), u, "Failed to parse report API URL"))
            .transpose()?;
        let sem = |lim: Option<usize>| {
            Arc::new(Semaphore::new(lim.unwrap_or(Semaphore::MAX_PERMITS).max(1)))
        };
        Ok(Self {
            data_providers,
            data_provider_labels,
            data_rr_counter: Arc::new(AtomicUsize::new(0)),
            witness_providers,
            witness_provider_labels,
            report_provider,
            report_provider_label: report_api.map(|u| endpoint_label(u, 0)),
            data_concurrency: sem(config.data_max_concurrent_requests),
            witness_concurrency: sem(config.witness_max_concurrent_requests),
            config,
        })
    }
    pub fn skip_block_verification(&self) -> bool {
        self.config.skip_block_verification
    }
    pub fn data_provider_count(&self) -> usize {
        self.data_providers.len()
    }
    pub fn witness_provider_count(&self) -> usize {
        self.witness_providers.len()
    }
    pub fn reports_validation(&self) -> bool {
        self.report_provider.is_some()
    }
    pub fn witness_provider_label(&self, idx: usize) -> Option<&str> {
        self.witness_provider_labels.get(idx).map(|l| &**l)
    }
    no_deadline_wrappers! {
        get_code(hash: B256) -> Bytes => get_code_with_deadline;
        get_block(block_id: BlockId, full_txs: bool) -> Block<Transaction> => get_block_with_deadline;
        get_latest_block_number() -> u64 => get_latest_block_number_with_deadline;
        get_header(block_id: BlockId, verify_hash: bool) -> Header => get_header_with_deadline;
        get_witness(number: u64, hash: B256) -> (SaltWitness, MptWitness) => get_witness_with_deadline;
        get_witness_light(number: u64, hash: B256) -> (LightWitness, MptWitness) => get_witness_light_with_deadline;
        get_transaction_by_hash(tx_hash: B256) -> Result<Option<(Transaction, B256)>> => get_transaction_by_hash_with_deadline;
    }
    async fn call_with_finish<W: Send + 'static, T: Send + 'static>(
        &self,
        m: RpcMethod,
        dl: Option<Instant>,
        be: bool,
        f: impl Fn(RpcEndpoint) -> BoxFuture<Result<W>>,
        fin: impl Fn(W) -> BoxFuture<Result<T>>,
    ) -> DeadlineResult<T> {
        let n = self.data_providers.len();
        let rr = if n > 1 { self.data_rr_counter.fetch_add(1, Ordering::Relaxed) % n } else { 0 };
        let cap = AttemptCap::Fixed(self.config.per_attempt_timeout);
        let ctx = RrCtx {
            provs: &self.data_providers,
            labels: &self.data_provider_labels,
            sem: &self.data_concurrency,
            policy: &self.config.rpc_retry,
            cap,
            rr_start: rr,
            method: m,
            metrics: self.config.metrics.as_ref(),
            dl,
            be,
        };
        round_robin_with_backoff(ctx, |ep, _| f(ep), |v, _| fin(v)).await
    }
    async fn call_dl<T: Send + 'static>(
        &self,
        m: RpcMethod,
        dl: Option<Instant>,
        be: bool,
        f: impl Fn(RpcEndpoint) -> BoxFuture<Result<T>>,
    ) -> DeadlineResult<T> {
        self.call_with_finish(m, dl, be, f, |v| Box::pin(async move { Ok(v) })).await
    }
    pub async fn get_code_with_deadline(
        &self,
        h: B256,
        dl: Option<Instant>,
    ) -> DeadlineResult<Bytes> {
        self.call_dl(RpcMethod::EthGetCodeByHash, dl, false, move |ep| {
            Box::pin(async move {
                let bytes: Bytes = ep.post_json("eth_getCodeByHash", &(h,)).await?;
                ensure!(
                    !bytes.is_empty() || h == revm::primitives::KECCAK_EMPTY,
                    "eth_getCodeByHash for {h:?} returned empty bytecode"
                );
                Ok(bytes)
            })
        })
        .await
    }
    pub async fn get_block_with_deadline(
        &self,
        id: BlockId,
        full: bool,
        dl: Option<Instant>,
    ) -> DeadlineResult<Block<Transaction>> {
        self.fetch_block_inner(id, full, !self.config.skip_block_verification, dl).await
    }
    pub async fn get_block_unchecked(&self, id: BlockId, full: bool) -> Block<Transaction> {
        self.fetch_block_inner(id, full, false, None).await.expect("None deadline")
    }
    pub async fn get_block_raw_json(&self, n: u64) -> RawBytes {
        let id = BlockId::Number(BlockNumberOrTag::Number(n));
        self.call_dl(RpcMethod::EthGetBlock, None, false, move |ep| {
            Box::pin(async move {
                let raw = ep.post_raw(encode_block_req(id, true)?).await?;
                Ok(raw.slice_ref(
                    extract_rpc_result(&raw)?.ok_or_else(|| eyre!("Block {n} not found"))?,
                ))
            })
        })
        .await
        .expect("None deadline")
    }
    async fn fetch_block_inner(
        &self,
        id: BlockId,
        full: bool,
        verify: bool,
        dl: Option<Instant>,
    ) -> DeadlineResult<Block<Transaction>> {
        self.call_with_finish(
            RpcMethod::EthGetBlock,
            dl,
            false,
            move |ep| Box::pin(async move { ep.post_raw(encode_block_req(id, full)?).await }),
            move |raw| {
                Box::pin(async move {
                    let len = raw.len();
                    let dec = move || -> Result<Block<Transaction>> {
                        let res = extract_rpc_result(&raw)?
                            .ok_or_else(|| eyre!("Block {id:?} not found"))?;
                        let b = parse_block_json(res, verify)?;
                        verify_block_id(id, b.header.number, b.header.hash, "Block")?;
                        Ok(b)
                    };
                    if len < BLOCKING_PARSE_THRESHOLD {
                        dec()
                    } else {
                        tokio::task::spawn_blocking(dec)
                            .await
                            .context("block parse/verify panicked")?
                    }
                })
            },
        )
        .await
    }
    pub async fn get_latest_block_number_with_deadline(
        &self,
        dl: Option<Instant>,
    ) -> DeadlineResult<u64> {
        self.latest_num(dl, false).await
    }
    pub async fn get_latest_block_number_best_effort(
        &self,
        dl: Option<Instant>,
    ) -> DeadlineResult<u64> {
        self.latest_num(dl, true).await
    }
    async fn latest_num(&self, dl: Option<Instant>, be: bool) -> DeadlineResult<u64> {
        self.call_dl(RpcMethod::EthBlockNumber, dl, be, |ep| {
            Box::pin(async move {
                Ok(ep
                    .post_json::<_, U64>("eth_blockNumber", &serde_json::json!([]))
                    .await?
                    .to::<u64>())
            })
        })
        .await
    }
    pub async fn get_header_with_deadline(
        &self,
        id: BlockId,
        verify: bool,
        dl: Option<Instant>,
    ) -> DeadlineResult<Header> {
        self.call_dl(RpcMethod::EthGetHeader, dl, false, move |ep| {
            Box::pin(async move {
                do_find_header(&ep, id, verify)
                    .await?
                    .ok_or_else(|| eyre!("Header {id:?} not found"))
            })
        })
        .await
    }
    pub async fn get_block_hash(&self, n: u64) -> B256 {
        let req = RawBytes::from(format!(
            "{{\"jsonrpc\":\"2.0\",\"method\":\"eth_getHeaderByNumber\",\"params\":[\"0x{n:x}\"],\"id\":1}}"
        ));
        self.call_dl(RpcMethod::EthGetHeader, None, false, move |ep| {
            let body = req.clone();
            Box::pin(async move {
                let raw = ep.post_raw(body).await?;
                let (num, hash) = extract_header_number_and_hash(&raw)?
                    .ok_or_else(|| eyre!("Header {n} not found"))?;
                ensure!(num == n, "Header number mismatch: requested {n}, got {num}");
                Ok(hash)
            })
        })
        .await
        .expect("None deadline")
    }
    pub async fn find_header(&self, id: BlockId, verify: bool) -> Option<Header> {
        self.call_dl(RpcMethod::EthGetHeader, None, false, move |ep| {
            Box::pin(async move { do_find_header(&ep, id, verify).await })
        })
        .await
        .expect("None deadline")
    }
    pub async fn get_witness_with_deadline(
        &self,
        n: u64,
        h: B256,
        dl: Option<Instant>,
    ) -> DeadlineResult<(SaltWitness, MptWitness)> {
        let w = self
            .witness_rr(
                0..self.witness_providers.len(),
                n,
                h,
                dl,
                decode_witness_response,
                "Witness decoded",
            )
            .await?;
        if let Some(ref m) = self.config.metrics {
            m.on_witness_fetch(WitnessSizeBreakdown::new(&w.0, &w.1));
        }
        Ok(w)
    }
    pub async fn get_witness_light_with_deadline(
        &self,
        n: u64,
        h: B256,
        dl: Option<Instant>,
    ) -> DeadlineResult<(LightWitness, MptWitness)> {
        self.witness_rr(
            0..self.witness_providers.len(),
            n,
            h,
            dl,
            decode_witness_response_light,
            "Witness light-decoded",
        )
        .await
    }
    async fn witness_from<T: Send + 'static>(
        &self,
        skip: usize,
        n: u64,
        h: B256,
        dl: Option<Instant>,
        decode: fn(&str) -> std::result::Result<T, crate::WitnessDecodingError>,
        msg: &'static str,
    ) -> std::result::Result<T, WitnessFetchError> {
        let configured = self.witness_providers.len();
        if skip >= configured {
            return Err(WitnessFetchError::NoProviderInRange { skip, configured });
        }
        Ok(self.witness_rr(skip..configured, n, h, dl, decode, msg).await?)
    }
    pub async fn get_witness_light_with_deadline_from(
        &self,
        skip: usize,
        n: u64,
        h: B256,
        dl: Option<Instant>,
    ) -> std::result::Result<(LightWitness, MptWitness), WitnessFetchError> {
        self.witness_from(skip, n, h, dl, decode_witness_response_light, "Witness light-decoded")
            .await
    }
    pub async fn get_witness_executor_with_deadline_from(
        &self,
        skip: usize,
        n: u64,
        h: B256,
        dl: Option<Instant>,
    ) -> std::result::Result<(LightWitnessExecutor, MptWitness), WitnessFetchError> {
        self.witness_from(
            skip,
            n,
            h,
            dl,
            decode_witness_response_executor,
            "Witness executor-decoded",
        )
        .await
    }
    pub async fn get_witness_light_first_provider_only(
        &self,
        n: u64,
        h: B256,
    ) -> (LightWitness, MptWitness) {
        self.witness_rr(0..1, n, h, None, decode_witness_response_light, "Witness light-decoded")
            .await
            .expect("None deadline")
    }
    #[instrument(level = "warn", skip_all, fields(block_number = n, block_hash = %h))]
    async fn witness_rr<T: Send + 'static>(
        &self,
        provs: std::ops::Range<usize>,
        n: u64,
        h: B256,
        dl: Option<Instant>,
        decode: fn(&str) -> std::result::Result<T, crate::WitnessDecodingError>,
        msg: &'static str,
    ) -> DeadlineResult<T> {
        let cap = match (dl, self.config.witness_per_attempt_timeout) {
            (Some(_), Some(c)) => {
                AttemptCap::ReserveHalf { ceiling: c.min(self.config.per_attempt_timeout) }
            }
            _ => AttemptCap::Fixed(self.config.per_attempt_timeout),
        };
        let req = encode_rpc_req(
            "mega_getBlockWitness",
            &(WitnessRequestKeys { block_number: U64::from(n), block_hash: h },),
        )
        .unwrap();
        let ctx = RrCtx {
            provs: &self.witness_providers[provs.clone()],
            labels: &self.witness_provider_labels[provs],
            sem: &self.witness_concurrency,
            policy: &self.config.rpc_retry,
            cap,
            rr_start: 0,
            method: RpcMethod::MegaGetBlockWitness,
            metrics: self.config.metrics.as_ref(),
            dl,
            be: false,
        };
        round_robin_with_backoff(
            ctx,
            move |ep, _| {
                let body = req.clone();
                Box::pin(async move { let t = Instant::now(); Ok((ep.post_raw(body).await?, t.elapsed().as_millis())) })
            },
            move |(raw, req_ms), label| Box::pin(async move {
                let (t, len) = (Instant::now(), raw.len());
                let run = move || -> Result<T> { decode(&extract_rpc_result_str(&raw)?).map_err(|e| eyre!("failed to decode witness response: {e}")) };
                let res = if len < BLOCKING_PARSE_THRESHOLD { run()? } else { tokio::task::spawn_blocking(run).await.context("decode panicked")?? };
                trace!(block_number = n, %h, provider = %label, request_ms = req_ms as u64, decode_ms = t.elapsed().as_millis() as u64, "{msg}");
                Ok(res)
            }),
        )
        .await
    }
    pub async fn set_validated_chain(
        &self,
        anchor: BlockRef,
        validated: BlockRef,
    ) -> Result<SetValidatedChainResponse> {
        let ep =
            self.report_provider.as_ref().ok_or_else(|| eyre!("Report provider not configured"))?;
        let (start, cap) = (Instant::now(), self.config.per_attempt_timeout);
        let (res, out) = match tokio::time::timeout(
            cap,
            ep.post_json("mega_setValidatedChain", &(anchor, validated)),
        )
        .await
        {
            Ok(Ok(r)) => (Ok(r), RpcAttemptOutcome::Success),
            Ok(Err(e)) => {
                (Err(eyre!("Failed to set validated chain: {e}")), RpcAttemptOutcome::Error)
            }
            Err(_) => {
                warn!(
                    method = RpcMethod::MegaSetValidatedChain.as_str(),
                    attempt_timeout_ms = cap.as_millis() as u64,
                    "Report RPC stalled"
                );
                (
                    Err(eyre!("mega_setValidatedChain timed out after {cap:?}")),
                    RpcAttemptOutcome::Timeout,
                )
            }
        };
        if let Some(ref m) = self.config.metrics {
            m.on_rpc_attempt(
                RpcMethod::MegaSetValidatedChain,
                self.report_provider_label.as_deref().unwrap_or("report"),
                out,
                start.elapsed().as_secs_f64(),
            );
        }
        res
    }
    pub async fn get_codes(
        &self,
        hashes: &[B256],
        verify: bool,
    ) -> std::result::Result<HashMap<B256, Bytecode>, CodeFetchError> {
        self.get_codes_with_deadline(hashes, verify, None).await
    }
    pub async fn get_codes_with_deadline(
        &self,
        hashes: &[B256],
        verify: bool,
        dl: Option<Instant>,
    ) -> std::result::Result<HashMap<B256, Bytecode>, CodeFetchError> {
        future::try_join_all(hashes.iter().map(|&h| async move {
            let code = Bytecode::new_raw(self.get_code_with_deadline(h, dl).await?);
            if verify {
                let actual = code.hash_slow();
                if actual != h {
                    return Err(CodeFetchError::VerificationFailure { requested: h, actual });
                }
            }
            Ok::<_, CodeFetchError>((h, code))
        }))
        .await
        .map(|pairs| pairs.into_iter().collect())
    }
    pub async fn get_transaction_by_hash_with_deadline(
        &self,
        h: B256,
        dl: Option<Instant>,
    ) -> DeadlineResult<Result<Option<(Transaction, B256)>>> {
        let tx: Option<Transaction> = self
            .call_dl(RpcMethod::EthGetTransactionByHash, dl, false, move |ep| {
                Box::pin(async move { ep.post_json("eth_getTransactionByHash", &(h,)).await })
            })
            .await?;
        Ok(match tx {
            Some(tx) => match tx.block_hash {
                Some(bh) => Ok(Some((tx, bh))),
                None => Err(eyre!("Transaction {h} is pending and has no block hash")),
            },
            None => Ok(None),
        })
    }
}
macro_rules! log_at {
    ($w:expr, $($a:tt)*) => { if $w { ::tracing::warn!($($a)*); } else { ::tracing::debug!($($a)*); } };
}
fn endpoint_label(url: &str, idx: usize) -> Arc<str> {
    let auth =
        url.split_once("://").map_or(url, |(_, r)| r).split(['/', '?', '#']).next().unwrap_or("");
    let host = auth.rsplit_once('@').map_or(auth, |(_, h)| h);
    Arc::from(if host.is_empty() { format!("provider_{idx}") } else { format!("{idx}:{host}") })
}
enum AttemptCap {
    Fixed(Duration),
    ReserveHalf { ceiling: Duration },
}
struct RrCtx<'a> {
    provs: &'a [RpcEndpoint],
    labels: &'a [Arc<str>],
    sem: &'a Semaphore,
    policy: &'a BackoffPolicy,
    cap: AttemptCap,
    rr_start: usize,
    method: RpcMethod,
    metrics: Option<&'a Arc<dyn RpcMetrics>>,
    dl: Option<Instant>,
    be: bool,
}
async fn round_robin_with_backoff<W: Send + 'static, T: Send + 'static>(
    c: RrCtx<'_>,
    f: impl Fn(RpcEndpoint, Arc<str>) -> BoxFuture<Result<W>>,
    finish: impl Fn(W, Arc<str>) -> BoxFuture<Result<T>>,
) -> DeadlineResult<T> {
    let (n, mut backoff, mut round, t0) =
        (c.provs.len(), c.policy.schedule(), 0u32, Instant::now());
    let give_up = |phase: &'static str,
                   round,
                   prov: Option<&str>,
                   pw: Option<Duration>,
                   att: Option<Duration>| {
        let elapsed = t0.elapsed();
        if let Some(m) = c.metrics {
            m.on_rpc_deadline_exceeded(c.method, elapsed.as_secs_f64());
        }
        log_at!(
            !c.be,
            method = c.method.as_str(),
            phase,
            provider = prov,
            round,
            elapsed_ms = elapsed.as_millis() as u64,
            permit_wait_ms = pw.map(|d| d.as_millis() as u64),
            attempt_ms = att.map(|d| d.as_millis() as u64),
            "RPC logical call gave up on its deadline"
        );
        RpcDeadlineExceeded { method: c.method, elapsed }
    };
    loop {
        let (mut last_err, warn_lvl) = (None, round >= 3);
        for off in 0..n {
            let q = Instant::now();
            if c.dl.is_some_and(|d| q >= d) {
                return Err(give_up("before_attempt", round, None, None, None));
            }
            let (slot, label) = ((c.rr_start + off) % n, &*c.labels[(c.rr_start + off) % n]);
            let acq = match c.dl {
                Some(d) => tokio::time::timeout_at(d.into(), c.sem.acquire()).await,
                None => Ok(c.sem.acquire().await),
            };
            let pw = q.elapsed();
            if let Some(m) = c.metrics {
                m.on_rpc_permit_wait(c.method, pw.as_secs_f64());
            }
            let Ok(permit) = acq else {
                return Err(give_up("permit_wait_clamped", round, None, Some(pw), None));
            };
            let (permit, att0) = (permit.expect("semaphore closed"), Instant::now());
            let to = match (c.dl, &c.cap) {
                (None, AttemptCap::Fixed(x) | AttemptCap::ReserveHalf { ceiling: x }) => *x,
                (Some(d), AttemptCap::Fixed(x)) => {
                    d.saturating_duration_since(Instant::now()).min(*x)
                }
                (Some(d), AttemptCap::ReserveHalf { ceiling: x }) => {
                    let rem = d.saturating_duration_since(Instant::now());
                    if off + 1 < n && rem / 2 >= MIN_RESERVE_HALF_ATTEMPT { rem / 2 } else { rem }
                        .min(*x)
                }
            };
            let att = match tokio::time::timeout(
                to,
                f(c.provs[slot].clone(), Arc::clone(&c.labels[slot])),
            )
            .await
            {
                Ok(Ok(w)) => {
                    let fin = finish(w, Arc::clone(&c.labels[slot]));
                    match match c.dl {
                        Some(d) => tokio::time::timeout_at(d.into(), fin).await,
                        None => Ok(fin.await),
                    } {
                        Ok(Ok(v)) => Ok(v),
                        Ok(Err(e)) => Err((e, RpcAttemptOutcome::Error)),
                        Err(_) => Err((
                            eyre!("{} finalize for {label} outran deadline", c.method.as_str()),
                            RpcAttemptOutcome::Timeout,
                        )),
                    }
                }
                Ok(Err(e)) => Err((e, RpcAttemptOutcome::Error)),
                Err(_) => Err((
                    eyre!("{} attempt against {label} timed out after {to:?}", c.method.as_str()),
                    RpcAttemptOutcome::Timeout,
                )),
            };
            let att_dt = att0.elapsed();
            drop(permit);
            let (err, mut out) = match att {
                Ok(v) => {
                    if let Some(m) = c.metrics {
                        m.on_rpc_attempt(
                            c.method,
                            label,
                            RpcAttemptOutcome::Success,
                            att_dt.as_secs_f64(),
                        );
                    }
                    return Ok(v);
                }
                Err(p) => p,
            };
            if out == RpcAttemptOutcome::Timeout && c.dl.is_some_and(|d| Instant::now() >= d) {
                out = RpcAttemptOutcome::DeadlineClamped;
            }
            if let Some(m) = c.metrics {
                m.on_rpc_attempt(c.method, label, out, att_dt.as_secs_f64());
            }
            if out == RpcAttemptOutcome::DeadlineClamped {
                return Err(give_up("attempt_clamped", round, Some(label), Some(pw), Some(att_dt)));
            }
            if out == RpcAttemptOutcome::Timeout {
                warn!(method = c.method.as_str(), provider = %label, round, attempt_timeout_ms = to.as_millis() as u64, "RPC provider stalled past per-attempt timeout, rotating");
            }
            if let Some(m) = c.metrics {
                m.on_rpc_retry(c.method);
            }
            if off + 1 < n && out != RpcAttemptOutcome::Timeout {
                log_at!(warn_lvl, method = c.method.as_str(), provider = %label, round, error = %err, "RPC provider failed, trying next");
            }
            last_err = Some(err);
        }
        let mut sleep_ms = backoff.next_sleep_ms();
        if let Some(d) = c.dl {
            let rem_ms = d.saturating_duration_since(Instant::now()).as_millis() as u64;
            if rem_ms == 0 {
                return Err(give_up("before_backoff", round, None, None, None));
            }
            sleep_ms = sleep_ms.min((rem_ms / 2).max(1));
        }
        log_at!(warn_lvl, method = c.method.as_str(), round, providers = n, sleep_ms, error = %last_err.unwrap(), "All providers failed this round, backing off");
        tokio::time::sleep(Duration::from_millis(sleep_ms)).await;
        round += 1;
    }
}
async fn do_find_header(ep: &RpcEndpoint, id: BlockId, verify: bool) -> Result<Option<Header>> {
    let hdr: Option<Header> = match id {
        BlockId::Hash(h) => ep.post_json("eth_getHeaderByHash", &(h.block_hash,)).await?,
        BlockId::Number(tag) => ep.post_json("eth_getHeaderByNumber", &(tag,)).await?,
    };
    let Some(hdr) = hdr else { return Ok(None) };
    verify_block_id(id, hdr.number, hdr.hash, "Header")?;
    if verify {
        let c = hdr.hash_slow();
        ensure!(c == hdr.hash, "Header hash mismatch: expected {:?}, computed {c:?}", hdr.hash);
    }
    Ok(Some(hdr))
}

#[cfg(test)]
mod tests;
