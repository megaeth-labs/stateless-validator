//! Live-node integration tests (`-- --ignored`) for `debug-trace-server`.
use std::{
    env,
    io::Read,
    sync::Arc,
    thread,
    time::{Duration, Instant},
};

use alloy_consensus::{SignableTransaction, TxLegacy};
use alloy_network::TxSignerSync;
use alloy_primitives::{Bytes, TxKind, U256, hex};
use alloy_signer_local::PrivateKeySigner;
use reqwest::{
    blocking::Client,
    header::{ACCEPT_ENCODING, CONTENT_ENCODING, HeaderMap},
};
use serde::Deserialize;
use serde_json::{Value, json};
const STORAGE_CONTRACT_HEX: &str = "6080604052602a60005534801561001557600080fd5b5060b3806100246000396000f3fe6080604052348015600f57600080fd5b506004361060325760003560e01c80633fa4f2451460375780635524107714604f575b600080fd5b603d6061565b60405190815260200160405180910390f35b605f600480360381019060599190606a565b6067565b005b60005481565b600055565b600060208284031215607b57600080fd5b503591905056fea264697066735822122000000000000000000000000000000000000000000000000000000000000000000064736f6c63430008130033";
const MIN_COMPRESS_SIZE: usize = 4096;
struct TestConfig {
    mega_reth_url: String,
    dts_url: String,
    metrics_url: String,
    test_block_count: usize,
    max_tx_per_block: usize,
    request_timeout: Duration,
    private_key: Option<String>,
    tx_send_count: usize,
}
impl TestConfig {
    fn from_env() -> Self {
        let _ = dotenvy::dotenv();
        let u = |k: &str, d: &str| env::var(k).unwrap_or_else(|_| d.into());
        let n = |k: &str, d: usize| env::var(k).ok().and_then(|s| s.parse().ok()).unwrap_or(d);
        Self {
            mega_reth_url: u("MEGA_RETH_URL", "http://localhost:49945"),
            dts_url: u("DEBUG_TRACE_SERVER_URL", "http://localhost:18545"),
            metrics_url: u("DEBUG_TRACE_SERVER_METRICS_URL", "http://localhost:48901/metrics"),
            test_block_count: n("TEST_BLOCK_COUNT", 5),
            max_tx_per_block: n("MAX_TX_PER_BLOCK", 3),
            request_timeout: Duration::from_secs(n("REQUEST_TIMEOUT_SECS", 120) as u64),
            private_key: env::var("TEST_PRIVATE_KEY").ok(),
            tx_send_count: n("TX_SEND_COUNT", 6),
        }
    }
}
#[derive(Deserialize, Debug)]
struct RpcResponse {
    result: Option<Value>,
    error: Option<Value>,
}
struct BlockInfo {
    number: u64,
    hash: String,
    tx_hashes: Vec<String>,
}
struct RpcClient(Client, String);
impl RpcClient {
    fn new(url: &str, to: Duration) -> Self {
        Self(Client::builder().timeout(to).build().expect("HTTP"), url.into())
    }
    fn post(&self, method: &str, params: Value) -> reqwest::blocking::Response {
        self.0
            .post(&self.1)
            .json(&json!({"jsonrpc": "2.0", "method": method, "params": params, "id": 1}))
            .send()
            .expect("HTTP POST")
    }
    fn call(&self, m: &str, p: Value) -> Result<RpcResponse, String> {
        self.post(m, p).json().map_err(|e| format!("Parse: {e}"))
    }
    fn hex_u64(&self, m: &str, p: Value) -> u64 {
        parse_hex_u64(self.call(m, p).unwrap().result.unwrap().as_str().unwrap())
    }
}
fn clients() -> (TestConfig, RpcClient, RpcClient) {
    let cfg = TestConfig::from_env();
    let (mr, dts) = (
        RpcClient::new(&cfg.mega_reth_url, cfg.request_timeout),
        RpcClient::new(&cfg.dts_url, cfg.request_timeout),
    );
    (cfg, mr, dts)
}
fn rpc_raw(c: &Client, url: &str, m: &str, p: Value, enc: Option<&str>) -> (HeaderMap, Vec<u8>) {
    let mut req = c.post(url).json(&json!({"jsonrpc": "2.0", "method": m, "params": p, "id": 1}));
    if let Some(e) = enc {
        req = req.header(ACCEPT_ENCODING, e);
    }
    let resp = req.send().expect("send");
    assert!(resp.status().is_success(), "HTTP {}", resp.status());
    (resp.headers().clone(), resp.bytes().expect("body").to_vec())
}
fn parse_hex_u64(s: &str) -> u64 {
    u64::from_str_radix(s.trim_start_matches("0x"), 16).unwrap()
}
fn find_blocks_with_txs(c: &RpcClient, count: usize, min_txs: usize) -> Vec<BlockInfo> {
    let mut blocks = Vec::new();
    for bn in (1..c.hex_u64("eth_blockNumber", json!([])).saturating_sub(5)).rev() {
        if blocks.len() >= count {
            break;
        }
        let Ok(resp) = c.call("eth_getBlockByNumber", json!([format!("0x{bn:x}"), true])) else {
            continue
        };
        let Some(b) = resp.result else { continue };
        let Some(txs) = b.get("transactions").and_then(Value::as_array) else { continue };
        if txs.len() < min_txs {
            continue;
        }
        let tx_hashes: Vec<_> =
            txs.iter().filter_map(|t| t["hash"].as_str().map(String::from)).collect();
        if !tx_hashes.is_empty() {
            let hash = b["hash"].as_str().unwrap_or_default().into();
            blocks.push(BlockInfo { number: bn, hash, tx_hashes });
        }
    }
    blocks
}
fn tracer_configs() -> Vec<(&'static str, Value)> {
    vec![
        ("default", json!({})),
        ("callTracer", json!({"tracer": "callTracer"})),
        ("callTracer+logs", json!({"tracer": "callTracer", "tracerConfig": {"withLog": true}})),
        ("4byteTracer", json!({"tracer": "4byteTracer"})),
        ("prestateTracer", json!({"tracer": "prestateTracer"})),
        (
            "prestateTracer+diff",
            json!({"tracer": "prestateTracer", "tracerConfig": {"diffMode": true}}),
        ),
        ("noopTracer", json!({"tracer": "noopTracer"})),
        ("flatCallTracer", json!({"tracer": "flatCallTracer"})),
    ]
}
fn normalize_json(v: &Value, key: Option<&str>) -> Value {
    match v {
        Value::Object(map) => {
            let mut ks: Vec<_> = map.keys().collect();
            ks.sort();
            Value::Object(
                ks.into_iter().map(|k| (k.clone(), normalize_json(&map[k], Some(k)))).collect(),
            )
        }
        Value::Array(arr) => Value::Array(arr.iter().map(|x| normalize_json(x, None)).collect()),
        Value::String(s) => Value::String(match () {
            _ if key == Some("returnValue") => s.strip_prefix("0x").unwrap_or(s).to_lowercase(),
            _ if s == "0x" => String::new(),
            _ if s.starts_with("0x") => s.to_lowercase(),
            _ => s.clone(),
        }),
        _ => v.clone(),
    }
}
fn assert_responses_match(label: &str, r1: &RpcResponse, r2: &RpcResponse) {
    match (&r1.error, &r2.error) {
        (Some(_), Some(_)) => return,
        (Some(e), None) => panic!("{label}: mega-reth error {e:?}"),
        (None, Some(e)) => panic!("{label}: dts error {e:?}"),
        (None, None) => {}
    }
    let n = |r: &RpcResponse| normalize_json(r.result.as_ref().unwrap(), None);
    assert_eq!(n(r1), n(r2), "{label}: mismatch");
}
fn check_rpc(mr: &RpcClient, dts: &RpcClient, m: &str, p: Value, label: &str) {
    assert_responses_match(label, &mr.call(m, p.clone()).unwrap(), &dts.call(m, p).unwrap());
}
fn cache_stats(dts: &RpcClient) -> (u64, u64, u64, u64) {
    let c = &dts.call("debug_getCacheStatus", json!([])).unwrap().result.unwrap()["responseCache"];
    let g = |k| c[k].as_u64().unwrap();
    (g("entryCount"), g("totalBytes"), g("hits"), g("misses"))
}
fn timing_ns(r: &reqwest::blocking::Response) -> u64 {
    r.headers().get("x-execution-time-ns").unwrap().to_str().unwrap().parse().unwrap()
}
fn send_tx(
    signer: &PrivateKeySigner,
    c: &RpcClient,
    cid: u64,
    to: TxKind,
    value: U256,
    input: Vec<u8>,
    gas_limit: u64,
) -> String {
    for attempt in 0..5u128 {
        let nonce = c.hex_u64(
            "eth_getTransactionCount",
            json!([format!("{:?}", signer.address()), "pending"]),
        );
        let base = c.hex_u64("eth_gasPrice", json!([])) as u128;
        let tx = TxLegacy {
            chain_id: Some(cid),
            nonce,
            gas_price: base + base * attempt / 10,
            gas_limit,
            to,
            value,
            input: Bytes::from(input.clone()),
        };
        let sig = signer.sign_transaction_sync(&mut tx.clone()).unwrap();
        let mut enc = Vec::new();
        tx.into_signed(sig).rlp_encode(&mut enc);
        let resp =
            c.call("eth_sendRawTransaction", json!([format!("0x{}", hex::encode(&enc))])).unwrap();
        if let Some(err) = &resp.error {
            let msg = err["message"].as_str().unwrap_or("");
            if msg.contains("nonce") || msg.contains("underpriced") {
                thread::sleep(Duration::from_millis(500));
                continue;
            }
            panic!("send tx error: {err:?}");
        }
        return resp.result.unwrap().as_str().unwrap().into();
    }
    panic!("failed to send tx after retries");
}
#[test]
#[ignore]
fn test_block_tags_and_consistency() {
    let (_, mr, dts) = clients();
    for tag in ["earliest", "finalized", "safe"] {
        if mr.call("eth_getBlockByNumber", json!([tag, false])).is_ok_and(|r| r.error.is_some()) {
            continue;
        }
        let p = json!([tag, {"tracer": "callTracer"}]);
        let (r1, r2) = (
            mr.call("debug_traceBlockByNumber", p.clone()).unwrap(),
            dts.call("debug_traceBlockByNumber", p).unwrap(),
        );
        if r1.error.is_none() && r2.error.is_none() {
            assert_responses_match(tag, &r1, &r2);
        }
    }
    let err = dts
        .call("debug_traceBlockByNumber", json!(["pending", {"tracer": "callTracer"}]))
        .unwrap()
        .error
        .expect("pending")
        .to_string()
        .to_lowercase();
    assert!(err.contains("pending") || err.contains("not supported"));
    let b = &find_blocks_with_txs(&mr, 1, 1)[0];
    let hex = format!("0x{:x}", b.number);
    for opts in [json!({"tracer": "callTracer"}), json!({})] {
        let a = dts.call("debug_traceBlockByNumber", json!([&hex, &opts])).unwrap();
        let c = dts.call("debug_traceBlockByHash", json!([&b.hash, &opts])).unwrap();
        assert_responses_match("byNum==byHash", &a, &c);
    }
    check_rpc(&mr, &dts, "trace_block", json!([&hex]), "trace_block");
    check_rpc(&mr, &dts, "trace_transaction", json!([&b.tx_hashes[0]]), "trace_tx");
}
#[test]
#[ignore]
fn test_debug_trace_consistency_and_concurrency() {
    let (cfg, mr, dts) = clients();
    let blocks = find_blocks_with_txs(&mr, cfg.test_block_count, 1);
    assert!(!blocks.is_empty());
    let tracers = tracer_configs();
    for b in &blocks {
        let hex = format!("0x{:x}", b.number);
        for (name, opts) in &tracers {
            check_rpc(&mr, &dts, "debug_traceBlockByNumber", json!([&hex, opts]), name);
        }
        check_rpc(&mr, &dts, "debug_traceBlockByHash", json!([&b.hash, {}]), "byHash");
        check_rpc(&mr, &dts, "trace_block", json!([&hex]), "trace_block");
        for tx in b.tx_hashes.iter().take(cfg.max_tx_per_block) {
            for (name, opts) in &tracers {
                check_rpc(&mr, &dts, "debug_traceTransaction", json!([tx, opts]), name);
            }
            check_rpc(&mr, &dts, "trace_transaction", json!([tx]), "trace_transaction");
        }
    }
    let (bn, url) = (blocks[0].number, Arc::new(cfg.dts_url));
    let hs: Vec<_> = (0..5)
        .map(|_| {
            let u = Arc::clone(&url);
            thread::spawn(move || {
                let r = RpcClient::new(&u, cfg.request_timeout)
                    .call(
                        "debug_traceBlockByNumber",
                        json!([format!("0x{bn:x}"), {"tracer": "callTracer"}]),
                    )
                    .unwrap();
                normalize_json(r.result.as_ref().unwrap(), None)
            })
        })
        .collect();
    let res: Vec<_> = hs.into_iter().map(|h| h.join().unwrap()).collect();
    assert!(res.windows(2).all(|w| w[0] == w[1]));
}
#[test]
#[ignore]
fn test_cache_metrics_compression_and_timing_headers() {
    let (cfg, mr, dts) = clients();
    let hex = format!("0x{:x}", find_blocks_with_txs(&mr, 1, 1)[0].number);
    let m0 = cache_stats(&dts).3;
    let r1 = dts.call("debug_traceBlockByNumber", json!([&hex, {"tracer": "callTracer"}])).unwrap();
    let (_, _, h1, m1) = cache_stats(&dts);
    assert!(r1.error.is_none() && m1 > m0);
    let r2 = dts.call("debug_traceBlockByNumber", json!([&hex, {"tracer": "callTracer"}])).unwrap();
    let (e2, b2, h2, m2) = cache_stats(&dts);
    assert!(h2 > h1 && m2 == m1 && r1.result == r2.result && e2 > 0 && b2 > 0);
    dts.call("debug_traceBlockByNumber", json!([&hex, {"tracer": "prestateTracer"}])).unwrap();
    assert!(cache_stats(&dts).3 > m2);
    let (_, _, th0, tm0) = cache_stats(&dts);
    dts.call("trace_block", json!([&hex])).unwrap();
    assert!(cache_stats(&dts).3 > tm0);
    dts.call("trace_block", json!([&hex])).unwrap();
    assert!(cache_stats(&dts).2 > th0);
    if let Ok(resp) = dts.0.get(&cfg.metrics_url).send() &&
        let Ok(txt) = resp.text()
    {
        assert!(!txt.is_empty());
    }
    let raw = Client::builder().timeout(cfg.request_timeout).no_gzip().no_brotli().build().unwrap();
    for enc in [None, Some("gzip, zstd")] {
        let (hdrs, body) = rpc_raw(&raw, &cfg.dts_url, "debug_getCacheStatus", json!([]), enc);
        assert!(body.len() < MIN_COMPRESS_SIZE && hdrs.get(CONTENT_ENCODING).is_none());
        serde_json::from_slice::<Value>(&body).unwrap();
    }
    for enc in ["gzip", "zstd"] {
        let (hdrs, body) = rpc_raw(
            &raw,
            &cfg.dts_url,
            "debug_traceBlockByNumber",
            json!(["latest", {"tracer": "callTracer"}]),
            Some(enc),
        );
        let sz: usize = hdrs["x-response-size"].to_str().unwrap().parse().unwrap();
        if sz < MIN_COMPRESS_SIZE {
            assert!(hdrs.get(CONTENT_ENCODING).is_none());
        } else {
            assert_eq!(hdrs.get(CONTENT_ENCODING).map(|v| v.to_str().unwrap()), Some(enc));
            let dec = if enc == "gzip" {
                let mut out = Vec::new();
                flate2::read::GzDecoder::new(&body[..]).read_to_end(&mut out).unwrap();
                out
            } else {
                zstd::decode_all(&body[..]).unwrap()
            };
            serde_json::from_slice::<Value>(&dec).unwrap();
        }
    }
    let light = timing_ns(&dts.post("debug_getCacheStatus", json!([])));
    let heavy = timing_ns(
        &dts.post("debug_traceBlockByNumber", json!(["latest", {"tracer": "callTracer"}])),
    );
    let _ = timing_ns(&dts.post("debug_traceBlockByNumber", json!(["0xffffffffff", {}])));
    assert!(light > 0 && light < 60_000_000_000 && heavy > 0);
}
#[test]
#[ignore]
fn test_send_tx_deploy_and_performance() {
    let (cfg, mr, dts) = clients();
    let hex = format!("0x{:x}", find_blocks_with_txs(&mr, 1, 1)[0].number);
    for (name, opts) in tracer_configs() {
        let _ = dts.call("debug_traceBlockByNumber", json!([&hex, &opts]));
        let t = Instant::now();
        let resp = dts.call("debug_traceBlockByNumber", json!([&hex, &opts])).unwrap();
        assert!(resp.error.is_none(), "{name}: {:?}", resp.error);
        println!("{name:<20} cache_hit {:>8.2} ms", t.elapsed().as_secs_f64() * 1000.0);
    }
    let Some(pk) = cfg.private_key else { return };
    let signer =
        PrivateKeySigner::from_slice(&hex::decode(pk.trim_start_matches("0x")).unwrap()).unwrap();
    let cid = mr.hex_u64("eth_chainId", json!([]));
    let code = hex::decode(STORAGE_CONTRACT_HEX).unwrap();
    let txs: Vec<String> = (0..cfg.tx_send_count)
        .map(|i| {
            if i % 3 == 0 {
                send_tx(&signer, &mr, cid, TxKind::Create, U256::ZERO, code.clone(), 3_000_000)
            } else {
                send_tx(
                    &signer,
                    &mr,
                    cid,
                    TxKind::Call(signer.address()),
                    U256::from(1),
                    vec![],
                    100_000,
                )
            }
        })
        .collect();
    let start = Instant::now();
    let bn = loop {
        assert!(start.elapsed() < Duration::from_secs(60), "timeout waiting for tx mining");
        let bns: Option<Vec<u64>> = txs
            .iter()
            .map(|h| {
                mr.call("eth_getTransactionReceipt", json!([h]))
                    .unwrap()
                    .result
                    .and_then(|v| v["blockNumber"].as_str().map(parse_hex_u64))
            })
            .collect();
        if let Some(v) = bns {
            break *v.last().unwrap();
        }
        thread::sleep(Duration::from_millis(500));
    };
    thread::sleep(Duration::from_secs(3));
    let hex = format!("0x{bn:x}");
    for (name, opts) in tracer_configs() {
        check_rpc(&mr, &dts, "debug_traceBlockByNumber", json!([&hex, &opts]), name);
        for tx in &txs {
            check_rpc(&mr, &dts, "debug_traceTransaction", json!([tx, &opts]), name);
        }
    }
    check_rpc(&mr, &dts, "trace_block", json!([&hex]), "trace_block");
    for tx in &txs {
        check_rpc(&mr, &dts, "trace_transaction", json!([tx]), "trace_tx");
    }
}
