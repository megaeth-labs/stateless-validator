use std::{
    collections::HashMap,
    sync::{
        Arc, Mutex,
        atomic::{AtomicUsize, Ordering},
    },
    time::{Duration, Instant},
};

use alloy_primitives::{B256, BlockHash, BlockNumber, Bytes, U64, keccak256};
use alloy_rpc_types_eth::{Block, BlockId, BlockNumberOrTag, BlockTransactions};
use jsonrpsee::{server::ServerHandle, types::ErrorObjectOwned};
use op_alloy_rpc_types::Transaction;
use stateless_core::{
    BlockFetcher, DivergenceLookups, PipelineConfig, StoreResult, block_fetcher, db::BlockMeta,
    find_divergence_point, pipeline::DivergenceError,
};
use stateless_test_utils::{
    fixtures::TestFixtures,
    mock_rpc::{header_stub, parse_hex_u64, serve},
};
use tokio::sync::Semaphore;
use tokio_util::sync::CancellationToken;

use super::{
    AttemptCap, BlockRef, CodeFetchError, RpcClient, RpcClientConfig, RpcEndpoint, RrCtx,
    SetValidatedChainResponse, WitnessFetchError, WitnessRequestKeys, endpoint_label,
    fast_json::{parse_block_json, verify_block_integrity},
    round_robin_with_backoff,
};
use crate::{
    BackoffPolicy,
    metrics::{RpcAttemptOutcome, RpcMethod, RpcMetrics},
    witness_encoding::encode_witness_response,
    witness_size::WitnessSizeBreakdown,
};
const LOCALHOST_A: &str = "http://localhost:8545";
const LOCALHOST_B: &str = "http://localhost:8546";
const FAST_BACKOFF: BackoffPolicy =
    BackoffPolicy::new(Duration::from_millis(1), Duration::from_millis(5));
fn err_obj(msg: &'static str) -> ErrorObjectOwned {
    ErrorObjectOwned::owned(-32000, msg, None::<()>)
}
fn fast_cfg() -> RpcClientConfig {
    RpcClientConfig { rpc_retry: FAST_BACKOFF, ..Default::default() }
}
fn mk_client(d: &[&str], w: &[&str], cfg: RpcClientConfig, rep: Option<&str>) -> RpcClient {
    RpcClient::new_with_config(d, w, cfg, rep).unwrap()
}
struct TestFetcher(RpcClient);
impl BlockFetcher for TestFetcher {
    type Output = ();
    async fn fetch(&self, _: u64) -> eyre::Result<()> {
        Ok(())
    }
    async fn latest_block_number(&self) -> eyre::Result<u64> {
        Ok(self.0.get_latest_block_number().await)
    }
    async fn block_hash(&self, n: u64) -> eyre::Result<BlockHash> {
        Ok(self.0.get_block_hash(n).await)
    }
    async fn latest_block_meta(&self) -> eyre::Result<BlockMeta> {
        Ok(BlockMeta::from_header(
            &self.0.get_header(BlockId::Number(BlockNumberOrTag::Latest), false).await,
        ))
    }
}
#[derive(Default)]
struct CapturingMetrics {
    attempts: Mutex<Vec<(RpcMethod, String, RpcAttemptOutcome)>>,
    permit_waits: Mutex<Vec<RpcMethod>>,
    deadlines: Mutex<Vec<RpcMethod>>,
}
impl RpcMetrics for CapturingMetrics {
    fn on_rpc_attempt(&self, m: RpcMethod, p: &str, o: RpcAttemptOutcome, _: f64) {
        self.attempts.lock().unwrap().push((m, p.to_owned(), o));
    }
    fn on_rpc_permit_wait(&self, m: RpcMethod, _: f64) {
        self.permit_waits.lock().unwrap().push(m);
    }
    fn on_rpc_deadline_exceeded(&self, m: RpcMethod, _: f64) {
        self.deadlines.lock().unwrap().push(m);
    }
    fn on_witness_fetch(&self, _: WitnessSizeBreakdown) {}
}
async fn start_bn_rpc(latest: u64, fail_first: usize) -> (ServerHandle, String, Arc<AtomicUsize>) {
    let calls = Arc::new(AtomicUsize::new(0));
    let c = calls.clone();
    let (h, url) = serve((), move |m| {
        m.register_method("eth_blockNumber", move |_, _, _| {
            if c.fetch_add(1, Ordering::SeqCst) < fail_first {
                Err(err_obj("fail"))
            } else {
                Ok(U64::from(latest))
            }
        })
        .unwrap();
    })
    .await;
    (h, url, calls)
}
#[test]
fn fast_block_json_matches_serde_across_all_mainnet_fixtures_and_rejects_forged_tx() {
    let fx = TestFixtures::mainnet_shared();
    assert!(!fx.blocks.is_empty());
    for (hash, block) in &fx.blocks {
        let json = serde_json::to_vec(block).unwrap();
        assert_eq!(&parse_block_json(&json, false).unwrap(), block, "{hash}");
    }
    for (num, hash) in fx.paired_blocks() {
        let block = &fx.blocks[&hash];
        assert_eq!(
            &parse_block_json(&serde_json::to_vec(block).unwrap(), true).unwrap(),
            block,
            "{num}"
        );
    }
    let mut tampered = fx.blocks.values().find(|b| !b.transactions.is_empty()).unwrap().clone();
    let BlockTransactions::Full(ref mut txs) = tampered.transactions else { panic!() };
    let mut tv = serde_json::to_value(&txs[0]).unwrap();
    tv["hash"] = serde_json::json!(B256::repeat_byte(0xAA));
    txs[0] = serde_json::from_value(tv).unwrap();
    assert!(
        verify_block_integrity(&tampered)
            .unwrap_err()
            .to_string()
            .contains("Transaction hash mismatch")
    );
    assert!(
        parse_block_json(&serde_json::to_vec(&tampered).unwrap(), true)
            .unwrap_err()
            .to_string()
            .contains("Transaction hash mismatch")
    );
}
#[test]
fn config_urls_and_endpoint_labels() {
    assert!(
        RpcClient::new(&[], &[LOCALHOST_A]).is_err() &&
            RpcClient::new(&[LOCALHOST_A], &[]).is_err() &&
            RpcClient::new(&["not-a-url"], &[LOCALHOST_A]).is_err()
    );
    let c = mk_client(
        &[LOCALHOST_A, LOCALHOST_B],
        &[LOCALHOST_A],
        RpcClientConfig::trace_server(),
        Some(LOCALHOST_B),
    );
    assert_eq!((c.data_provider_count(), c.witness_provider_count()), (2, 1));
    assert!(
        c.skip_block_verification() &&
            c.reports_validation() &&
            !RpcClientConfig::validator().skip_block_verification
    );
    assert_eq!(
        (c.witness_provider_label(0), c.witness_provider_label(1)),
        (Some("0:localhost:8545"), None)
    );
    assert_eq!(
        &*endpoint_label("https://u:p@rpc.example.com:8443/v1?k=1", 2),
        "2:rpc.example.com:8443"
    );
    assert_eq!(
        (&*endpoint_label("http://127.0.0.1:8545/", 0), &*endpoint_label("http:///", 3)),
        ("0:127.0.0.1:8545", "provider_3")
    );
}
#[tokio::test]
async fn divergence_and_fetcher_integration() {
    struct Local(HashMap<u64, BlockHash>, u64);
    impl DivergenceLookups for Local {
        fn get_hash(&self, n: BlockNumber) -> StoreResult<Option<BlockHash>> {
            Ok(self.0.get(&n).copied())
        }
        fn get_earliest(&self) -> StoreResult<Option<(BlockNumber, BlockHash)>> {
            Ok(self.0.get(&self.1).map(|&h| (self.1, h)))
        }
    }
    for (div, expect) in [(9u64, Some(9u64)), (5, Some(5)), (0, None)] {
        let (mut loc, mut rem) = (HashMap::new(), HashMap::new());
        for n in 1..=10 {
            loc.insert(n, BlockHash::from([n as u8; 32]));
            rem.insert(n, BlockHash::from([if n <= div { n as u8 } else { n as u8 + 100 }; 32]));
        }
        let (_h, url) = serve(rem, |m| {
            m.register_method("eth_getHeaderByNumber", |p, ctx, _| {
                let n = parse_hex_u64(&p.one::<String>()?);
                let h = ctx.get(&n).copied().ok_or_else(|| err_obj("missing"))?;
                Ok::<_, ErrorObjectOwned>(header_stub(n, h))
            })
            .unwrap();
        })
        .await;
        let res = find_divergence_point(
            &TestFetcher(RpcClient::new(&[&url], &[&url]).unwrap()),
            &Local(loc, 1),
            10,
        )
        .await;
        match expect {
            Some(e) => assert_eq!(res.unwrap(), e),
            None => assert!(matches!(res, Err(DivergenceError::CatastrophicReorg { .. }))),
        }
    }
    let (_h, url, calls) = start_bn_rpc(10, 0).await;
    let f = Arc::new(TestFetcher(RpcClient::new(&[&url], &[&url]).unwrap()));
    let (tx, _rx) = kanal::bounded(8);
    let mut cfg = PipelineConfig::default();
    cfg.sync_target = Some(5);
    block_fetcher(f.clone(), tx, 6, Arc::new(cfg), CancellationToken::new()).await.unwrap();
    let (tx, rx) = kanal::bounded(8);
    let mut cfg2 = PipelineConfig::default();
    (cfg2.concurrent_workers, cfg2.sync_target, cfg2.poll_interval) =
        (1, Some(10), Duration::from_millis(10));
    let handle = tokio::spawn(block_fetcher(f, tx, 10, Arc::new(cfg2), CancellationToken::new()));
    assert!(rx.to_async().recv().await.is_ok());
    handle.await.unwrap().unwrap();
    assert!(calls.load(Ordering::SeqCst) >= 1);
}
#[tokio::test]
async fn round_robin_failover_block_verify_and_headers() {
    let (_h1, u1, c1) = start_bn_rpc(42, 0).await;
    let (_h2, u2, c2) = start_bn_rpc(42, 0).await;
    let client = mk_client(&[&u1, &u2], &[&u1], fast_cfg(), None);
    for _ in 0..4 {
        assert_eq!(client.get_latest_block_number().await, 42);
    }
    assert_eq!((c1.load(Ordering::SeqCst), c2.load(Ordering::SeqCst)), (2, 2));
    let (_h3, u3, c3) = start_bn_rpc(7, 1).await;
    let (_h4, u4, c4) = start_bn_rpc(7, 1).await;
    assert_eq!(mk_client(&[&u3, &u4], &[&u3], fast_cfg(), None).get_latest_block_number().await, 7);
    assert!(c3.load(Ordering::SeqCst) >= 2 && c4.load(Ordering::SeqCst) >= 1);
    let vh = alloy_consensus::Header { number: 1, ..Default::default() };
    let vblk = Block::<Transaction>::empty(alloy_rpc_types_eth::Header {
        hash: vh.hash_slow(),
        inner: vh,
        ..Default::default()
    });
    let mut bad = vblk.clone();
    bad.header.hash = B256::repeat_byte(0xEE);
    let blk_srv = |blk: Block<Transaction>| async move {
        let cnt = Arc::new(AtomicUsize::new(0));
        let cc = cnt.clone();
        let (h, u) = serve((), move |m| {
            m.register_method("eth_getBlockByNumber", move |_, _, _| {
                cc.fetch_add(1, Ordering::SeqCst);
                Ok::<_, ErrorObjectOwned>(blk.clone())
            })
            .unwrap();
        })
        .await;
        (h, u, cnt)
    };
    let (_hb1, ub1, cb1) = blk_srv(bad).await;
    let (_hb2, ub2, cb2) = blk_srv(vblk.clone()).await;
    let bc = mk_client(&[&ub1, &ub2], &[&ub1], fast_cfg(), None);
    assert_eq!(bc.get_block(BlockId::Number(1.into()), true).await.header.hash, vblk.header.hash);
    assert_eq!((cb1.load(Ordering::SeqCst), cb2.load(Ordering::SeqCst)), (1, 1));
    assert!(!bc.get_block_raw_json(1).await.is_empty());
    let (_hh, uh) = serve((), |m| {
        m.register_method("eth_getHeaderByNumber", |_, _, _| {
            Ok::<Option<alloy_rpc_types_eth::Header>, ErrorObjectOwned>(None)
        })
        .unwrap();
    })
    .await;
    assert!(
        RpcClient::new(&[&uh], &[&uh])
            .unwrap()
            .find_header(BlockId::Number(99.into()), false)
            .await
            .is_none()
    );
}
#[tokio::test]
async fn witness_routing_codes_and_set_validated_chain() {
    let (sw, mw) = TestFixtures::mainnet_shared().first_paired_witness();
    let wire = encode_witness_response(&sw, &mw).unwrap();
    let spawn_wit = |resp: Option<String>| async move {
        let cnt = Arc::new(AtomicUsize::new(0));
        let cc = cnt.clone();
        let (h, u) = serve((), move |m| {
            m.register_method("mega_getBlockWitness", move |p, _, _| {
                cc.fetch_add(1, Ordering::SeqCst);
                let _k: WitnessRequestKeys = p.one()?;
                resp.clone().ok_or_else(|| err_obj("no witness"))
            })
            .unwrap();
        })
        .await;
        (h, u, cnt)
    };
    let (_w0, wu0, wc0) = spawn_wit(Some(wire.clone())).await;
    let (_w1, wu1, wc1) = spawn_wit(Some(wire)).await;
    let metrics = Arc::new(CapturingMetrics::default());
    let cfg = RpcClientConfig { metrics: Some(metrics.clone()), ..fast_cfg() };
    let c = mk_client(&[&wu0], &[&wu0, &wu1], cfg, None);
    let _ = c.get_witness(1, B256::ZERO).await;
    let _ = c.get_witness_light_first_provider_only(1, B256::ZERO).await;
    assert_eq!((wc0.load(Ordering::SeqCst), wc1.load(Ordering::SeqCst)), (2, 0));
    let _ = c.get_witness_light_with_deadline_from(1, 1, B256::ZERO, None).await.unwrap();
    let _ = c.get_witness_executor_with_deadline_from(1, 1, B256::ZERO, None).await.unwrap();
    assert_eq!(wc1.load(Ordering::SeqCst), 2);
    assert!(metrics.attempts.lock().unwrap().last().unwrap().1.starts_with("1:"));
    let oob = c.get_witness_light_with_deadline_from(2, 1, B256::ZERO, None).await;
    assert!(matches!(oob, Err(WitnessFetchError::NoProviderInRange { skip: 2, configured: 2 })));
    let code = Bytes::from_static(&[0x60, 0x00]);
    let (ch, empty_h, bad_h) =
        (keccak256(&code), revm::primitives::KECCAK_EMPTY, B256::repeat_byte(0x77));
    let map = HashMap::from([
        (ch, code.clone()),
        (empty_h, Bytes::new()),
        (bad_h, Bytes::from_static(&[0x01])),
        (B256::repeat_byte(0x88), Bytes::new()),
    ]);
    let (_ch, cu) = serve(map, |m| {
        m.register_method("eth_getCodeByHash", |p, ctx, _| {
            Ok::<_, ErrorObjectOwned>(ctx.get(&p.one::<B256>()?).cloned().unwrap_or_default())
        })
        .unwrap();
    })
    .await;
    let cc = mk_client(&[&cu], &[&cu], fast_cfg(), None);
    assert_eq!(cc.get_codes(&[ch], true).await.unwrap()[&ch].original_byte_slice(), code.as_ref());
    assert!(cc.get_code(empty_h).await.is_empty());
    assert!(
        matches!(cc.get_codes(&[bad_h], true).await, Err(CodeFetchError::VerificationFailure { requested, .. }) if requested == bad_h)
    );
    let dl = Some(Instant::now() + Duration::from_millis(30));
    assert!(cc.get_code_with_deadline(B256::repeat_byte(0x88), dl).await.is_err());
    let (_rh, ru) = serve((), |m| {
        m.register_method("mega_setValidatedChain", |p, _, _| {
            let (a, v): (BlockRef, BlockRef) = p.parse()?;
            Ok::<_, ErrorObjectOwned>(SetValidatedChainResponse {
                accepted: true,
                anchor: Some(a),
                validated: Some(v),
            })
        })
        .unwrap();
    })
    .await;
    let (a, v) = (BlockRef::new(10, B256::repeat_byte(1)), BlockRef::new(20, B256::repeat_byte(2)));
    let exp = SetValidatedChainResponse { accepted: true, anchor: Some(a), validated: Some(v) };
    assert_eq!(
        mk_client(&[&ru], &[&ru], fast_cfg(), Some(&ru)).set_validated_chain(a, v).await.unwrap(),
        exp
    );
}
#[tokio::test]
async fn timeouts_deadlines_metrics_and_finalize_clamping() {
    let (_hs, us) = serve((), |m| {
        m.register_async_method("eth_blockNumber", |_, _, _| async {
            tokio::time::sleep(Duration::from_secs(10)).await;
            Ok::<_, ErrorObjectOwned>(U64::from(1u64))
        })
        .unwrap();
    })
    .await;
    let (_hf, uf, _) = start_bn_rpc(99, 0).await;
    let metrics = Arc::new(CapturingMetrics::default());
    let cfg = RpcClientConfig {
        per_attempt_timeout: Duration::from_millis(60),
        metrics: Some(metrics.clone()),
        ..fast_cfg()
    };
    let c = mk_client(&[&us, &uf], &[&us], cfg, None);
    assert_eq!(c.get_latest_block_number().await, 99);
    assert!(
        metrics.attempts.lock().unwrap().iter().any(|(_, _, o)| *o == RpcAttemptOutcome::Timeout)
    );
    let m2 = Arc::new(CapturingMetrics::default());
    let cfg2 = RpcClientConfig {
        data_max_concurrent_requests: Some(1),
        metrics: Some(m2.clone()),
        ..fast_cfg()
    };
    let c2 = mk_client(&[&us], &[&us], cfg2, None);
    let _held = c2.data_concurrency.clone().acquire_owned().await.unwrap();
    let dl = Some(Instant::now() + Duration::from_millis(25));
    assert!(c2.get_latest_block_number_best_effort(dl).await.is_err());
    assert_eq!((m2.deadlines.lock().unwrap().len(), m2.permit_waits.lock().unwrap().len()), (1, 1));
    let ep = RpcEndpoint::parse(reqwest::Client::new(), LOCALHOST_A, "url").unwrap();
    let (labels, sem, m3) = (
        [endpoint_label(LOCALHOST_A, 0)],
        Semaphore::new(1),
        Arc::new(CapturingMetrics::default()),
    );
    let m3_dyn: Arc<dyn RpcMetrics> = m3.clone();
    let ctx = RrCtx {
        provs: std::slice::from_ref(&ep),
        labels: &labels,
        sem: &sem,
        policy: &FAST_BACKOFF,
        cap: AttemptCap::ReserveHalf { ceiling: Duration::from_secs(10) },
        rr_start: 0,
        method: RpcMethod::EthBlockNumber,
        metrics: Some(&m3_dyn),
        dl: Some(Instant::now() + Duration::from_millis(40)),
        be: false,
    };
    let err = round_robin_with_backoff(
        ctx,
        |_, _| Box::pin(async { Ok(()) }),
        |(), _| {
            Box::pin(async {
                tokio::time::sleep(Duration::from_secs(10)).await;
                Ok(())
            })
        },
    )
    .await
    .unwrap_err();
    assert_eq!(
        (err.method, m3.attempts.lock().unwrap()[0].2, m3.deadlines.lock().unwrap().len()),
        (RpcMethod::EthBlockNumber, RpcAttemptOutcome::DeadlineClamped, 1)
    );
}
