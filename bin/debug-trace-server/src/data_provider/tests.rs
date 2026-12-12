use std::sync::atomic::Ordering;

use stateless_common::{BackoffPolicy, RpcClientConfig};
use stateless_test_utils::{
    fixtures::TestFixtures,
    mock_r2::{mock_r2, mock_r2_held},
    mock_rpc::consistent_header,
};

use super::{
    test_support::{
        block_and_witness_rpc, delayed_witness_rpc, hanging_url, noop_contract_cache,
        scripted_witness_rpc, start_mock_rpc,
    },
    *,
};
use crate::server_db::test_support::StubBlockStore;
fn routing_fixture(urls: &[&str], generator_first: bool) -> (RpcClient, WitnessFetchConfig) {
    let config = RpcClientConfig {
        rpc_retry: BackoffPolicy::new(Duration::from_millis(1), Duration::from_millis(2)),
        ..RpcClientConfig::trace_server()
    };
    let (rpc, mut cfg) = cap_fixture(urls, config);
    cfg.generator_first = generator_first;
    (rpc, cfg)
}
fn cap_fixture(urls: &[&str], config: RpcClientConfig) -> (RpcClient, WitnessFetchConfig) {
    let rpc = RpcClient::new_with_config(&urls[..1], urls, config, None).unwrap();
    let cfg = WitnessFetchConfig {
        local_window: 100,
        generator_first: true,
        ..WitnessFetchConfig::with_defaults(1)
    };
    (rpc, cfg)
}
fn fixture_block_and_cache() -> (Block<Transaction>, LightWitness, Arc<ContractCache>) {
    let (block, witness, contracts) = test_support::fixture_parts();
    let cache = noop_contract_cache();
    let codes: Vec<_> = crate::tracing_executor::extract_code_hashes(&witness)
        .into_iter()
        .map(|h| {
            (h, contracts.get(&h).cloned().unwrap_or_else(|| Bytecode::new_raw(vec![0u8].into())))
        })
        .collect();
    cache.insert(&codes).unwrap();
    (block, witness, cache)
}
fn provider_with_tiers(
    url: &str,
    db: Option<Arc<dyn BlockStore>>,
    bdc: Option<Arc<BlockDataCache>>,
    cc: Arc<ContractCache>,
) -> DataProvider {
    let config = RpcClientConfig {
        rpc_retry: BackoffPolicy::new(Duration::from_millis(1), Duration::from_millis(2)),
        per_attempt_timeout: Duration::from_millis(150),
        ..RpcClientConfig::trace_server()
    };
    let rpc = Arc::new(RpcClient::new_with_config(&[url], &[url], config, None).unwrap());
    DataProvider::new(
        rpc,
        db,
        bdc,
        cc,
        WitnessFetchConfig::with_defaults(DEFAULT_WITNESS_TIMEOUT_SECS),
        Duration::from_secs(1),
        1024,
    )
}
fn provider_at(url: &str, db: Option<Option<B256>>) -> DataProvider {
    provider_with_tiers(
        url,
        db.map(|h| {
            Arc::new(StubBlockStore { canonical_hash: h, ..Default::default() })
                as Arc<dyn BlockStore>
        }),
        None,
        noop_contract_cache(),
    )
}
fn mainnet_wire() -> String {
    let (s, m): (_, MptWitness) = TestFixtures::mainnet_shared().first_paired_witness();
    stateless_common::encode_witness_response(&s, &m).unwrap()
}
fn mainnet_r2_payload() -> Vec<u8> {
    let (s, m): (_, MptWitness) = TestFixtures::mainnet_shared().first_paired_witness();
    stateless_common::encode_witness_payload(&s, &m).unwrap().1
}
fn r2_source(ep: &str) -> R2WitnessTransport {
    R2WitnessTransport::new(
        ep,
        "witness-test".into(),
        "ak".into(),
        "sk".into(),
        stateless_r2::fetch::FetchTimeouts {
            per_attempt: Duration::from_secs(5),
            connect: stateless_r2::fetch::DEFAULT_CONNECT_TIMEOUT,
        },
        BackoffPolicy::new(Duration::from_millis(5), Duration::from_millis(20)),
        None,
    )
    .unwrap()
}
#[test]
fn pure_routing_budget_memo_and_error_rules() {
    for (can, tip, n, win, exp) in [
        (true, None, 100, 4096, (0, "witness_generator")),
        (true, Some(5000), 904, 4096, (1, "witness_historical")),
        (true, Some(5000), 905, 4096, (0, "witness_generator")),
        (true, Some(u64::MAX), u64::MAX, 4096, (0, "witness_generator")),
        (false, Some(5000), 900, 100, (0, "witness_generator")),
        (true, Some(5000), 900, 100, (1, "witness_historical")),
        (true, Some(5000), 4999, 100, (0, "witness_generator")),
    ] {
        assert_eq!(witness_route(can, tip, n, win), exp);
    }
    for (w, b, exp) in [(8, 13, 8), (20, 13, 6), (13, 13, 6)] {
        assert_eq!(permit_reserve(Duration::from_secs(w), Duration::from_secs(b)).as_secs(), exp);
    }
    let mut cfg = WitnessFetchConfig::with_defaults(10);
    cfg.old_block_witness_timeout = Duration::from_secs(8);
    assert_eq!(
        (witness_budget(None, 42, &cfg), witness_budget(Some(42), 42, &cfg)),
        (Duration::from_secs(10), Duration::from_secs(8))
    );
    cfg.old_block_witness_timeout = Duration::from_secs(30);
    assert_eq!(witness_budget(Some(42), 42, &cfg), Duration::from_secs(10));
    let memo = CanonicalHashMemo::new(16);
    memo.insert(42, B256::from([1u8; 32]));
    memo.on_reorg(CANONICAL_MEMO_MIN_DEPTH - 1);
    assert!(memo.get(&42).is_some());
    memo.on_reorg(CANONICAL_MEMO_MIN_DEPTH);
    assert!(memo.get(&42).is_none());
    let w_err: DataProviderError = RpcDeadlineExceeded {
        method: stateless_common::RpcMethod::MegaGetBlockWitness,
        elapsed: Duration::from_secs(3),
    }
    .into();
    assert!(matches!(w_err, DataProviderError::Timeout { stage: TimeoutStage::Witness, .. }));
    let r_err: DataProviderError =
        WitnessFetchError::NoProviderInRange { skip: 2, configured: 1 }.into();
    assert!(matches!(r_err, DataProviderError::Internal(_)));
}
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn tiers_canonical_hash_memo_tags_and_timeouts() {
    let (block, witness, cc) = fixture_block_and_cache();
    let hash = block.header.hash;
    let store = Arc::new(StubBlockStore {
        canonical_tip: Some(block.header.number),
        block_data: Some((block.clone(), witness.clone())),
        ..Default::default()
    });
    let cache = Arc::new(BlockDataCache::new(1024 * 1024 * 1024));
    let p = provider_with_tiers(&hanging_url(), Some(Arc::clone(&store) as _), Some(cache), cc);
    let (a, b) = (
        p.get_block_data_by_hash(hash, p.fetch_deadline()).await.unwrap(),
        p.get_block_data_by_hash(hash, p.fetch_deadline()).await.unwrap(),
    );
    assert!(Arc::ptr_eq(&a, &b));
    assert_eq!(
        (store.block_reads.load(Ordering::Relaxed), store.tip_reads.load(Ordering::Relaxed)),
        (1, 1)
    );
    let h1 = B256::from([1u8; 32]);
    assert_eq!(
        provider_at(&hanging_url(), Some(Some(h1)))
            .resolve_canonical_hash(7, Instant::now() + Duration::from_millis(300))
            .await
            .unwrap(),
        h1
    );
    let (handle, url, hits) = start_mock_rpc(500).await;
    let (p_stateless, p_fin, dl) =
        (provider_at(&url, None), provider_at(&url, None), Instant::now() + Duration::from_secs(2));
    let deep = p_stateless.resolve_canonical_hash(42, dl).await.unwrap();
    assert_eq!(hits.block_number.load(Ordering::Relaxed), 1);
    assert_eq!(
        p_stateless.resolve_canonical_hash(450, dl).await.unwrap(),
        consistent_header(450).hash
    );
    assert_eq!(hits.block_number.load(Ordering::Relaxed), 1);
    assert_eq!(
        p_fin.resolve_block_number(BlockNumberOrTag::Finalized, dl).await.unwrap(),
        (500, Some(consistent_header(500).hash))
    );
    assert_eq!(
        p_fin.resolve_block_number(BlockNumberOrTag::Number(7), dl).await.unwrap(),
        (7, None)
    );
    assert_eq!(
        p_fin.resolve_block_number(BlockNumberOrTag::Earliest, dl).await.unwrap(),
        (0, None)
    );
    handle.stop().unwrap();
    let short = Instant::now() + Duration::from_millis(200);
    assert_eq!(p_stateless.resolve_canonical_hash(42, short).await.unwrap(), deep);
    assert!(p_stateless.resolve_canonical_hash(450, short).await.is_err());
    assert_eq!(
        p_fin.resolve_canonical_hash(500, short).await.unwrap(),
        consistent_header(500).hash
    );
    let err = provider_at(&hanging_url(), None)
        .resolve_block_number(BlockNumberOrTag::Latest, Instant::now() + Duration::from_millis(200))
        .await
        .unwrap_err();
    assert!(matches!(err, DataProviderError::Timeout { stage: TimeoutStage::Block, .. }));
}
async fn fw(
    rpc: &RpcClient,
    cfg: &WitnessFetchConfig,
    r2: Option<&R2WitnessTransport>,
    bn: u64,
    dl: Instant,
) -> DataProviderResult<(LightWitnessExecutor, MptWitness)> {
    fetch_witness(rpc, cfg, r2, Some(5000), 5000, bn, B256::ZERO, dl).await
}
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn witness_routing_r2_fallback_and_hop_caps() {
    let (ha, url_a, hits_a) = scripted_witness_rpc(0, None).await;
    let (hb, url_b, hits_b) = scripted_witness_rpc(0, None).await;
    let (rpc, cfg) = routing_fixture(&[&url_a, &url_b], true);
    let _ = fw(&rpc, &cfg, None, 900, Instant::now() + Duration::from_millis(120)).await;
    assert!(hits_a.load(Ordering::Relaxed) == 0 && hits_b.load(Ordering::Relaxed) >= 1);
    let _ = fw(&rpc, &cfg, None, 5000, Instant::now() + Duration::from_millis(120)).await;
    assert!(hits_a.load(Ordering::Relaxed) >= 1);
    let (rpc_no_gen, cfg_no_gen) = routing_fixture(&[&url_a, &url_b], false);
    let prev = hits_a.load(Ordering::Relaxed);
    let _ =
        fw(&rpc_no_gen, &cfg_no_gen, None, 900, Instant::now() + Duration::from_millis(120)).await;
    assert!(hits_a.load(Ordering::Relaxed) > prev);
    for h in [ha, hb] {
        h.stop().unwrap();
    }
    let (r2_ok, r2_hits) = mock_r2(vec![(200, mainnet_r2_payload())]).await;
    let (hc, url_c, hits_c) = scripted_witness_rpc(0, None).await;
    let (rpc, cfg) = routing_fixture(&[&url_c], true);
    let r2 = r2_source(&r2_ok);
    for bn in [900, 5000] {
        fw(&rpc, &cfg, Some(&r2), bn, Instant::now() + Duration::from_secs(5)).await.unwrap();
    }
    assert_eq!((r2_hits.load(Ordering::SeqCst), hits_c.load(Ordering::Relaxed)), (2, 0));
    hc.stop().unwrap();
    let (r2_hung, _) = mock_r2_held(200, Duration::from_secs(30)).await;
    let (hd, url_d, hits_d) = scripted_witness_rpc(0, None).await;
    let (he, url_e, hits_e) = scripted_witness_rpc(0, Some(mainnet_wire())).await;
    let (rpc, cfg) = routing_fixture(&[&url_d, &url_e], true);
    let r2 = r2_source(&r2_hung);
    let t0 = Instant::now();
    fw(&rpc, &cfg, Some(&r2), 900, t0 + Duration::from_secs(2)).await.unwrap();
    assert!(
        t0.elapsed() < Duration::from_secs(2) &&
            hits_d.load(Ordering::Relaxed) == 0 &&
            hits_e.load(Ordering::Relaxed) >= 1
    );
    let t0 = Instant::now();
    let (hf, url_f, _) = scripted_witness_rpc(0, Some(mainnet_wire())).await;
    let (rpc_f, cfg_f) = routing_fixture(&[&url_f], true);
    fw(&rpc_f, &cfg_f, Some(&r2), 5000, t0 + Duration::from_millis(1600)).await.unwrap();
    assert!(t0.elapsed() < Duration::from_millis(600));
    for h in [hd, he, hf] {
        h.stop().unwrap();
    }
    let (hg, url_g, hits_g) = scripted_witness_rpc(1, Some(mainnet_wire())).await;
    let (hh, url_h, _) = scripted_witness_rpc(usize::MAX, None).await;
    let cap_cfg = RpcClientConfig {
        rpc_retry: BackoffPolicy::new(Duration::from_millis(20), Duration::from_millis(40)),
        witness_per_attempt_timeout: Some(Duration::from_secs(6)),
        ..RpcClientConfig::trace_server()
    };
    let (rpc_cap, cfg_cap) = cap_fixture(&[&url_g, &hanging_url(), &url_h], cap_cfg.clone());
    fw(&rpc_cap, &cfg_cap, None, 5001, Instant::now() + Duration::from_secs(1)).await.unwrap();
    assert!(hits_g.load(Ordering::Relaxed) >= 2);
    for h in [hg, hh] {
        h.stop().unwrap();
    }
    let (hs, url_s, hits_s) = delayed_witness_rpc(Duration::from_millis(500), mainnet_wire()).await;
    let (rpc_s, cfg_s) = cap_fixture(&[&url_s], cap_cfg);
    fw(&rpc_s, &cfg_s, None, 5001, Instant::now() + Duration::from_secs(1)).await.unwrap();
    assert_eq!(hits_s.load(Ordering::Relaxed), 1);
    hs.stop().unwrap();
}
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn drift_detection_and_in_flight_cancellation_cleanup() {
    let (block, witness, cc) = fixture_block_and_cache();
    let (number, hash) = (block.header.number, block.header.hash);
    let (handle, url) = block_and_witness_rpc(block.clone(), None).await;
    let p = provider_with_tiers(&url, None, None, cc);
    let t0 = Instant::now();
    let err =
        p.get_block_data(hash, Some(number + 1), t0 + Duration::from_secs(8)).await.err().unwrap();
    assert!(
        matches!(err, DataProviderError::Internal(_)) &&
            err.to_string().contains("not the supplied") &&
            t0.elapsed() < Duration::from_secs(3)
    );
    handle.stop().unwrap();
    let store =
        Arc::new(StubBlockStore { block_data: Some((block, witness)), ..Default::default() });
    let err = provider_with_tiers(&hanging_url(), Some(store), None, noop_contract_cache())
        .get_block_data(hash, Some(number + 1), Instant::now() + Duration::from_secs(2))
        .await
        .err()
        .unwrap();
    assert!(err.to_string().contains("not the supplied"));
    let url = hanging_url();
    let rpc = Arc::new(
        RpcClient::new_with_config(&[&url], &[&url], RpcClientConfig::trace_server(), None)
            .unwrap(),
    );
    let provider = Arc::new(DataProvider::new(
        rpc,
        None,
        None,
        noop_contract_cache(),
        WitnessFetchConfig::with_defaults(DEFAULT_WITNESS_TIMEOUT_SECS),
        Duration::from_secs(60),
        1024,
    ));
    let p2 = Arc::clone(&provider);
    let h = tokio::spawn(async move {
        p2.get_block_data_by_hash(B256::from([0xAB; 32]), p2.fetch_deadline()).await
    });
    tokio::time::sleep(Duration::from_millis(150)).await;
    assert_eq!(provider.in_flight.len(), 1);
    h.abort();
    let _ = h.await;
    assert!(provider.in_flight.is_empty());
}
