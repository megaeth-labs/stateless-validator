use std::{net::TcpListener, sync::atomic::Ordering};

use stateless_common::{BackoffPolicy, RpcClientConfig};
use stateless_test_utils::{
    fixtures::TestFixtures,
    mock_r2::{mock_r2, mock_r2_held},
    mock_rpc::consistent_header,
};

use super::{
    test_support::{block_and_witness_rpc, scripted_witness_rpc, start_mock_rpc},
    *,
};
use crate::server_db::test_support::StubBlockStore;

/// Compile-time trait bounds + timeout constants.
#[test]
fn type_bounds_and_timeout_constants() {
    fn _assert_clone<T: Clone + Send + Sync>() {}
    fn _assert_sync<T: Send + Sync>() {}
    // BlockData is intentionally not Clone — callers share it via `Arc<BlockData>`.
    _assert_sync::<BlockData>();
    _assert_clone::<Arc<RpcClient>>();
    _assert_clone::<Option<Arc<dyn BlockStore>>>();
    // `Shared` is `Clone` by design — that's the whole reason we use it here.
    _assert_clone::<BlockDataFuture>();

    assert_eq!(DEFAULT_WITNESS_TIMEOUT_SECS, 8);
    assert_eq!(Duration::from_secs(DEFAULT_WITNESS_TIMEOUT_SECS).as_millis(), 8000);
}

/// Witness-source routing boundary: historical iff `number + local_window <= tip`;
/// unknown tip and window overflow are conservatively recent (RPC path).
#[test]
fn historical_routing_boundary() {
    assert!(!is_historical(None, 100, 4096), "unknown tip is recent");
    assert!(is_historical(Some(5000), 904, 4096), "904 + 4096 == 5000: exactly at the window");
    assert!(!is_historical(Some(5000), 905, 4096), "one inside the window is recent");
    assert!(!is_historical(Some(5000), 5000, 4096), "the tip itself is recent");
    assert!(is_historical(Some(4096), 0, 4096), "genesis with tip == window");
    assert!(!is_historical(Some(4095), 0, 4096));
    assert!(!is_historical(Some(u64::MAX), u64::MAX, 4096), "overflowing horizon is recent");
    assert!(is_historical(Some(100), 50, 0), "zero window: everything at/below tip");
    // The deployed window is the wide one, and the R2 frontier band is not: a block 1000
    // below the tip is a bucket hole for the band while still recent for routing.
    assert!(
        !is_historical(Some(5000), 4000, DEFAULT_WITNESS_LOCAL_WINDOW),
        "the routing window is far wider than the R2 band",
    );
}

/// Route selection: the skip-generator chain and the `witness_historical` label apply
/// only when the generator may be skipped (declared generator + fallback) AND the block
/// is historical; everything else stays on the full chain under the `witness_generator`
/// label.
#[test]
fn witness_route_selection() {
    // No declared generator (or no fallback to skip to): always the full chain.
    assert_eq!(witness_route(false, Some(5000), 900, 100), (0, "witness_generator"));
    assert_eq!(witness_route(true, Some(5000), 900, 100), (1, "witness_historical"));
    assert_eq!(witness_route(true, Some(5000), 4999, 100), (0, "witness_generator"));
    assert_eq!(witness_route(true, None, 900, 100), (0, "witness_generator"), "unknown tip");
}

/// Fast-retry client over `witness_urls` plus a routing config (1 s budgets, 100-block
/// window) for the `fetch_witness` dispatch tests below.
fn routing_fixture(
    witness_urls: &[&str],
    generator_first: bool,
) -> (RpcClient, WitnessFetchConfig) {
    let config = RpcClientConfig {
        rpc_retry: BackoffPolicy::new(Duration::from_millis(1), Duration::from_millis(2)),
        ..RpcClientConfig::trace_server()
    };
    let (rpc_client, mut cfg) = cap_fixture(witness_urls, config);
    cfg.generator_first = generator_first;
    (rpc_client, cfg)
}

/// [`routing_fixture`] with the client config under the caller's control — the hop-cap
/// tests vary it, and their budgets come from the explicit `deadline` they pass to
/// [`fetch_witness`]. `witness_urls[0]` doubles as the data endpoint and the generator
/// (first witness provider); `generator_first` stays on, matching the deployment shape
/// the cap protects.
fn cap_fixture(witness_urls: &[&str], config: RpcClientConfig) -> (RpcClient, WitnessFetchConfig) {
    let rpc_client =
        RpcClient::new_with_config(&witness_urls[..1], witness_urls, config, None).unwrap();
    let cfg = WitnessFetchConfig {
        local_window: 100,
        generator_first: true,
        ..WitnessFetchConfig::with_defaults(1)
    };
    (rpc_client, cfg)
}

/// Builds a fixture `(block, witness)` pair plus a contract cache pre-loaded with every
/// code hash the witness references, so DB-served fetches never fall through to RPC.
fn fixture_block_and_cache() -> (Block<Transaction>, LightWitness, Arc<ContractCache>) {
    let (block, witness, contracts) = test_support::fixture_parts();
    let contract_cache = test_support::noop_contract_cache();
    let codes: Vec<(B256, Bytecode)> = crate::tracing_executor::extract_code_hashes(&witness)
        .into_iter()
        .map(|h| {
            let code =
                contracts.get(&h).cloned().unwrap_or_else(|| Bytecode::new_raw(vec![0u8].into()));
            (h, code)
        })
        .collect();
    contract_cache.insert(&codes).unwrap();
    (block, witness, contract_cache)
}

/// Provider over `url` with optional DB / memory-cache tiers and a caller-supplied
/// contract cache, using a fast-fail retry config (150 ms attempts, millisecond
/// backoff) and a 1 s fetch budget so hang tests stay fast.
fn provider_with_tiers(
    url: &str,
    db: Option<Arc<dyn BlockStore>>,
    block_data_cache: Option<Arc<BlockDataCache>>,
    contract_cache: Arc<ContractCache>,
) -> DataProvider {
    let config = RpcClientConfig {
        rpc_retry: BackoffPolicy::new(Duration::from_millis(1), Duration::from_millis(2)),
        per_attempt_timeout: Duration::from_millis(150),
        ..RpcClientConfig::trace_server()
    };
    let rpc_client = Arc::new(RpcClient::new_with_config(&[url], &[url], config, None).unwrap());
    DataProvider::new(
        rpc_client,
        db,
        block_data_cache,
        contract_cache,
        WitnessFetchConfig::with_defaults(DEFAULT_WITNESS_TIMEOUT_SECS),
        Duration::from_secs(1),
        1024,
    )
}

/// The admission queue keeps a usable share of the budget under any legal timeout pair.
///
/// `--witness-timeout` may legally be set at or above `--block-fetch-timeout` — the witness
/// sub-deadline is a `min` against the outer one, so a larger value simply never binds. A
/// reserve of the raw witness timeout would then swallow the whole budget and leave a
/// permit wait of zero, silently reducing `--admission-max-queue` to a no-op: the server
/// would shed hard at exactly `max_concurrent` while the permit-wait histogram read zero,
/// pointing an operator at client load rather than at their own timeout setting.
#[test]
fn permit_reserve_never_swallows_the_whole_budget() {
    let secs = Duration::from_secs;
    for (witness, block_fetch, expected_reserve, note) in [
        (8u64, 13u64, secs(8), "the ordinary case: the witness stage keeps its full budget"),
        (20, 13, secs(13) / 2, "inverted: capped at half, so the queue keeps the other half"),
        (13, 13, secs(13) / 2, "equal budgets are the boundary and must stay usable"),
    ] {
        let reserve = permit_reserve(secs(witness), secs(block_fetch));
        assert_eq!(reserve, expected_reserve, "{note}");
        assert!(
            reserve < secs(block_fetch),
            "{note}: a reserve equal to the whole budget would leave a zero-length permit \
             wait, silently reducing --admission-max-queue to a no-op"
        );
    }
}

/// The provider hands that same reserve to the cutoff a request actually waits against.
#[test]
fn permit_cutoff_leaves_the_queue_usable() {
    let provider =
        provider_with_tiers("http://127.0.0.1:1", None, None, test_support::noop_contract_cache());
    assert!(provider.max_permit_wait() > Duration::ZERO, "the queue is not a no-op");
    assert!(provider.permit_cutoff(provider.fetch_deadline()) > Instant::now());
}

/// [`provider_with_tiers`] with no memory cache and an empty noop-backed contract
/// cache.
fn provider_with(url: &str, db: Option<Arc<dyn BlockStore>>) -> DataProvider {
    provider_with_tiers(url, db, None, test_support::noop_contract_cache())
}

/// A DB-served block populates the memory cache: the second request for the same hash is
/// served from memory — no DB block read, and no fresh tip read for the block-distance
/// histogram — and shares the same allocation.
#[tokio::test]
async fn db_hit_populates_memory_cache_and_second_read_skips_db() {
    let (block, witness, contract_cache) = fixture_block_and_cache();
    let hash = block.header.hash;
    let store = Arc::new(StubBlockStore {
        canonical_tip: Some(block.header.number),
        block_data: Some((block, witness)),
        ..Default::default()
    });
    let cache = Arc::new(BlockDataCache::new(1024 * 1024 * 1024));
    let provider = provider_with_tiers(
        &test_support::hanging_url(),
        Some(Arc::clone(&store) as Arc<dyn BlockStore>),
        Some(Arc::clone(&cache)),
        contract_cache,
    );

    let first = provider
        .get_block_data(hash, None, provider.fetch_deadline())
        .await
        .expect("db-served fetch");
    let second = provider
        .get_block_data(hash, None, provider.fetch_deadline())
        .await
        .expect("memory-served fetch");

    assert_eq!(store.block_reads.load(Ordering::Relaxed), 1, "second read must come from memory");
    assert!(Arc::ptr_eq(&first, &second), "memory hits share the same allocation");
    assert_eq!(cache.stats().hits, 1);
    assert_eq!(
        store.tip_reads.load(Ordering::Relaxed),
        1,
        "the memory hit must record its distance from the memoized tip, not a DB read"
    );
}

/// A pre-seeded memory entry is served before DB and RPC: with a hanging upstream and no
/// DB, the request must return instantly instead of burning the block-fetch deadline.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn memory_hit_short_circuits_before_db_and_rpc() {
    let (block, witness, contract_cache) = fixture_block_and_cache();
    let hash = block.header.hash;
    let cache = Arc::new(BlockDataCache::new(1024 * 1024 * 1024));
    cache.insert(hash, Arc::new(BlockData::new(block, witness, HashMap::default())));
    let provider =
        provider_with_tiers(&test_support::hanging_url(), None, Some(cache), contract_cache);

    let start = std::time::Instant::now();
    let data =
        provider.get_block_data(hash, None, provider.fetch_deadline()).await.expect("memory hit");
    assert!(
        start.elapsed() < Duration::from_millis(500),
        "memory hit must not reach the hanging upstream"
    );
    assert_eq!(data.block.header.hash, hash);
}

/// With the memory cache disabled, every request re-reads the DB.
#[tokio::test]
async fn disabled_block_data_cache_reads_db_each_time() {
    let (block, witness, contract_cache) = fixture_block_and_cache();
    let hash = block.header.hash;
    let store =
        Arc::new(StubBlockStore { block_data: Some((block, witness)), ..Default::default() });
    let provider = provider_with_tiers(
        &test_support::hanging_url(),
        Some(Arc::clone(&store) as Arc<dyn BlockStore>),
        None,
        contract_cache,
    );

    provider.get_block_data(hash, None, provider.fetch_deadline()).await.expect("first db read");
    provider.get_block_data(hash, None, provider.fetch_deadline()).await.expect("second db read");
    assert_eq!(store.block_reads.load(Ordering::Relaxed), 2);
}

/// [`provider_with`] over a [`StubBlockStore`] whose canonical window answers with
/// the given fixed hash.
fn provider_at(url: &str, db: Option<Option<B256>>) -> DataProvider {
    provider_with(
        url,
        db.map(|hash| {
            Arc::new(StubBlockStore { canonical_hash: hash, ..Default::default() })
                as Arc<dyn BlockStore>
        }),
    )
}

/// The local canonical index answers first: a DB hit never consults the upstream —
/// pinned by pointing the provider at a hanging listener that would eat the deadline.
#[tokio::test]
async fn resolve_canonical_hash_prefers_db_index() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let url = format!("http://{}/", listener.local_addr().unwrap());
    let _listener = listener;

    let h1 = B256::from([1u8; 32]);
    let provider = provider_at(&url, Some(Some(h1)));
    let deadline = Instant::now() + Duration::from_millis(300);
    assert_eq!(provider.resolve_canonical_hash(7, deadline).await.unwrap(), h1);
}

/// Stateless mode (no DB) and local-cache mode with a DB miss both resolve the hash
/// upstream via `eth_getHeaderByNumber`, hash-verified — the mock serves
/// self-consistent headers.
#[tokio::test]
async fn resolve_canonical_hash_resolves_upstream_without_db_or_on_db_miss() {
    let (handle, url, _hits) = start_mock_rpc(1_000_000).await;

    for db in [None, Some(None)] {
        let provider = provider_at(&url, db);
        let deadline = Instant::now() + Duration::from_secs(2);
        assert_eq!(
            provider.resolve_canonical_hash(42, deadline).await.unwrap(),
            consistent_header(42).hash
        );
    }
    handle.stop().unwrap();
}

/// The memo: an upstream-resolved hash for a depth-final height below the canonical
/// window is memoized (the window itself untouched), so the next resolution needs no
/// upstream at all — pinned by stopping the mock server between resolves. A shallow
/// height (within the safety depth of the tip) is never memoized and must fail once
/// the upstream is gone.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn resolve_canonical_hash_memoizes_depth_final_upstream_answers() {
    use stateless_core::{ChainStore, DivergenceLookups};

    use crate::server_db::test_support::make_block_meta;

    let (handle, url, hits) = start_mock_rpc(200).await;
    let dir = tempfile::tempdir().unwrap();
    let server_db = Arc::new(crate::server_db::ServerDB::new(dir.path().join("t.redb")).unwrap());
    // The anchor-init path installs the canonical window as a single row at {200}:
    // height 42 is more than the safety depth below that tip, height 199 is not.
    ChainStore::reset_to_anchor(&*server_db, &make_block_meta(200)).unwrap();

    let provider = provider_with(&url, Some(Arc::clone(&server_db) as Arc<dyn BlockStore>));
    let deadline = Instant::now() + Duration::from_secs(2);
    let resolved = provider.resolve_canonical_hash(42, deadline).await.unwrap();
    assert_eq!(resolved, consistent_header(42).hash);
    let shallow = provider.resolve_canonical_hash(199, deadline).await.unwrap();
    assert_eq!(shallow, consistent_header(199).hash);
    assert_eq!(
        ChainStore::get_block_hash(&*server_db, 42).unwrap(),
        None,
        "the canonical window must not be touched by memoization"
    );
    assert_eq!(DivergenceLookups::get_earliest(&*server_db).unwrap().unwrap().0, 200);
    assert_eq!(
        hits.block_number.load(Ordering::Relaxed),
        0,
        "a present window tip must gate the memo without an upstream tip seed"
    );

    // With the upstream gone: the depth-final height serves from the memo; the
    // shallow one must go upstream every time, and now fails.
    handle.stop().unwrap();
    let deadline = Instant::now() + Duration::from_millis(300);
    assert_eq!(provider.resolve_canonical_hash(42, deadline).await.unwrap(), resolved);
    let deadline = Instant::now() + Duration::from_millis(300);
    assert!(provider.resolve_canonical_hash(199, deadline).await.is_err());
}

/// Stateless mode with numeric-only traffic: no `latest` lookup ever raises the tip
/// hint, so the first resolution must learn the tip itself — via the throttled
/// `eth_blockNumber` seed — for the memo to ever fill. Later depth-final heights are
/// admitted by the seeded hint and shallow heights stay unmemoized, both without a
/// second seed call (the throttle); pinned by the seed counter and by stopping the
/// upstream.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn resolve_canonical_hash_seeds_tip_for_stateless_numeric_traffic() {
    let (handle, url, hits) = start_mock_rpc(500).await;
    let provider = provider_at(&url, None);
    let deadline = Instant::now() + Duration::from_secs(2);

    // Cold hint: height 42 alone cannot pass the gate, so the seed fires once and
    // tip 500 admits it as depth-final.
    let deep = provider.resolve_canonical_hash(42, deadline).await.unwrap();
    assert_eq!(deep, consistent_header(42).hash);
    assert_eq!(hits.block_number.load(Ordering::Relaxed), 1, "cold hint must seed exactly once");

    // 400 passes on the seeded hint (500 - 64 = 436); 450 fails the gate and its
    // seed attempt lands inside the throttle window. Neither re-fetches the tip.
    let mid = provider.resolve_canonical_hash(400, deadline).await.unwrap();
    let shallow = provider.resolve_canonical_hash(450, deadline).await.unwrap();
    assert_eq!(shallow, consistent_header(450).hash);
    assert_eq!(hits.block_number.load(Ordering::Relaxed), 1, "further seeds must be throttled");

    // Upstream gone: both depth-final heights serve from the memo; the shallow one
    // was never memoized and must fail upstream.
    handle.stop().unwrap();
    let deadline = Instant::now() + Duration::from_millis(300);
    assert_eq!(provider.resolve_canonical_hash(42, deadline).await.unwrap(), deep);
    assert_eq!(provider.resolve_canonical_hash(400, deadline).await.unwrap(), mid);
    assert!(provider.resolve_canonical_hash(450, deadline).await.is_err());
}

/// The memo owns its reorg policy: reorgs shallower than the finality margin cannot
/// touch memoized (depth-final) heights and leave the memo intact; from the margin
/// on, the assumption every binding relied on is breached and everything goes.
#[test]
fn only_margin_deep_reorgs_clear_the_memo() {
    let memo = CanonicalHashMemo::new(16);
    memo.insert(42, B256::from([1u8; 32]));

    memo.on_reorg(CANONICAL_MEMO_MIN_DEPTH - 1);
    assert!(memo.get(&42).is_some(), "a sub-margin reorg must keep the memo");

    memo.on_reorg(CANONICAL_MEMO_MIN_DEPTH);
    assert!(memo.get(&42).is_none(), "a margin-deep reorg must clear the memo");
}

/// A hanging upstream surfaces as a typed `Timeout` bounded by the caller's deadline —
/// hash resolution shares the request budget and cannot hang the caller.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn resolve_canonical_hash_surfaces_timeout_when_upstream_hangs() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let url = format!("http://{}/", listener.local_addr().unwrap());
    let _listener = listener;

    let provider = provider_at(&url, None);
    let start = Instant::now();
    let deadline = Instant::now() + Duration::from_millis(300);
    let err = provider.resolve_canonical_hash(42, deadline).await.unwrap_err();
    assert!(
        matches!(err, DataProviderError::Timeout { stage: TimeoutStage::Block, .. }),
        "expected Timeout{{Block}}, got: {err:?}",
    );
    assert!(
        start.elapsed() < Duration::from_secs(3),
        "deadline must bound the hang; elapsed: {:?}",
        start.elapsed(),
    );
}

/// End-to-end routing dispatch through `fetch_witness`: a historical block must never
/// touch the first (generator) endpoint, while a recent block probes it first.
#[tokio::test]
async fn fetch_witness_routes_historical_blocks_past_the_generator() {
    let (ha, url_a, hits_a) = scripted_witness_rpc(0, None).await;
    let (hb, url_b, hits_b) = scripted_witness_rpc(0, None).await;
    let (rpc_client, cfg) = routing_fixture(&[url_a.as_str(), url_b.as_str()], true);
    let db_tip = Some(5000);
    let chain_tip = 5000;

    // Historical block (900 + 100 <= 5000): the generator endpoint must stay untouched.
    let deadline = Instant::now() + Duration::from_millis(150);
    let result =
        fetch_witness(&rpc_client, &cfg, None, db_tip, chain_tip, 900, B256::ZERO, deadline).await;
    assert!(result.is_err(), "the mock only returns errors, so the deadline must fire");
    assert_eq!(hits_a.load(Ordering::Relaxed), 0, "historical fetch must skip the generator");
    assert!(hits_b.load(Ordering::Relaxed) >= 1, "the fallback endpoint must be tried");

    // Recent block (the tip itself): the full chain, generator first.
    let deadline = Instant::now() + Duration::from_millis(150);
    let _ =
        fetch_witness(&rpc_client, &cfg, None, db_tip, chain_tip, 5000, B256::ZERO, deadline).await;
    assert!(hits_a.load(Ordering::Relaxed) >= 1, "recent fetch must probe the generator");

    ha.stop().unwrap();
    hb.stop().unwrap();
}

/// A declared generator with no fallback has nothing to skip to: a historical block must
/// still fetch through the sole endpoint without tripping the skip assert. Pins the
/// `>= 2` fallback guard in `fetch_witness` — a `>= 1` regression would pass every other
/// test and panic in production on the first historical fetch.
#[tokio::test]
async fn fetch_witness_single_endpoint_serves_historical_from_generator() {
    let (ha, url_a, hits_a) = scripted_witness_rpc(0, None).await;
    let (rpc_client, cfg) = routing_fixture(&[url_a.as_str()], true);

    // Historical block (900 + 100 <= 5000) with no fallback endpoint configured.
    let deadline = Instant::now() + Duration::from_millis(150);
    let result =
        fetch_witness(&rpc_client, &cfg, None, Some(5000), 5000, 900, B256::ZERO, deadline).await;
    assert!(result.is_err(), "the mock only returns errors, so the deadline must fire");
    assert!(hits_a.load(Ordering::Relaxed) >= 1, "the sole endpoint must serve historical blocks");

    ha.stop().unwrap();
}

/// Two durable endpoints without a declared generator must never skip: historical blocks
/// still probe the first endpoint. Pins routing as an explicit opt-in — a pure failover
/// pair keeps its pre-routing behavior, with no endpoint special by position.
#[tokio::test]
async fn fetch_witness_without_generator_never_skips() {
    let (ha, url_a, hits_a) = scripted_witness_rpc(0, None).await;
    let (hb, url_b, _hits_b) = scripted_witness_rpc(0, None).await;
    let (rpc_client, cfg) = routing_fixture(&[url_a.as_str(), url_b.as_str()], false);

    // Historical block (900 + 100 <= 5000): with no declared generator, the first
    // endpoint stays in the rotation.
    let deadline = Instant::now() + Duration::from_millis(150);
    let result =
        fetch_witness(&rpc_client, &cfg, None, Some(5000), 5000, 900, B256::ZERO, deadline).await;
    assert!(result.is_err(), "the mock only returns errors, so the deadline must fire");
    assert!(hits_a.load(Ordering::Relaxed) >= 1, "first endpoint must not be skipped");

    ha.stop().unwrap();
    hb.stop().unwrap();
}

/// Fixture witness encoded as the RPC wire string (`encode_witness_response`).
fn fixture_wire() -> String {
    let (salt_witness, mpt_witness): (_, MptWitness) =
        TestFixtures::mainnet_shared().first_paired_witness();
    stateless_common::encode_witness_response(&salt_witness, &mpt_witness)
        .expect("fixture witness must encode")
}

/// Fixture witness encoded as an R2 object body (the uploader's wire format).
fn fixture_r2_payload() -> Vec<u8> {
    let (salt_witness, mpt_witness): (_, MptWitness) =
        TestFixtures::mainnet_shared().first_paired_witness();
    stateless_common::encode_witness_payload(&salt_witness, &mpt_witness)
        .expect("fixture witness must encode")
        .1
}

/// A block whose witness is in the bucket is served from R2 alone — historical and
/// frontier alike — with neither the generator nor the fallback touched. The frontier
/// case is why every fetch probes R2: the bucket can lead the generator at the tip
/// (see [`fetch_witness`]).
#[tokio::test]
async fn fetch_witness_serves_from_r2_for_historical_and_frontier() {
    let (r2_endpoint, r2_hits) = mock_r2(vec![(200, fixture_r2_payload())]).await;
    let (ha, url_a, hits_a) = scripted_witness_rpc(0, None).await;
    let (hb, url_b, hits_b) = scripted_witness_rpc(0, None).await;
    let (rpc_client, cfg) = routing_fixture(&[url_a.as_str(), url_b.as_str()], true);
    let r2 = crate::r2_witness::test_support::source(&r2_endpoint);

    // Historical (900 + 100 <= 5000), then the tip itself — the most frontier a block
    // gets; `mock_r2` repeats its last scripted response.
    for block_number in [900, 5000] {
        let deadline = Instant::now() + Duration::from_secs(5);
        let result = fetch_witness(
            &rpc_client,
            &cfg,
            Some(&r2),
            Some(5000),
            5000,
            block_number,
            B256::ZERO,
            deadline,
        )
        .await;
        assert!(result.is_ok(), "R2 must serve block {block_number}: {:?}", result.err());
    }
    assert_eq!(r2_hits.load(Ordering::SeqCst), 2, "exactly one R2 GET per fetch");
    assert_eq!(hits_a.load(Ordering::Relaxed), 0, "generator must stay untouched");
    assert_eq!(hits_b.load(Ordering::Relaxed), 0, "RPC fallback must stay untouched");

    ha.stop().unwrap();
    hb.stop().unwrap();
}

/// Any R2 failure falls back to the RPC chain — which still skips the generator for
/// historical blocks — instead of surfacing to the caller.
#[tokio::test]
async fn fetch_witness_falls_back_to_the_rpc_chain_when_r2_misses() {
    let (r2_endpoint, r2_hits) = mock_r2(vec![(404, "<Code>NoSuchKey</Code>")]).await;
    let (ha, url_a, hits_a) = scripted_witness_rpc(0, None).await;
    let (hb, url_b, hits_b) = scripted_witness_rpc(0, None).await;
    let (rpc_client, cfg) = routing_fixture(&[url_a.as_str(), url_b.as_str()], true);
    let r2 = crate::r2_witness::test_support::source(&r2_endpoint);

    let deadline = Instant::now() + Duration::from_millis(150);
    let result =
        fetch_witness(&rpc_client, &cfg, Some(&r2), Some(5000), 5000, 900, B256::ZERO, deadline)
            .await;
    assert!(result.is_err(), "the RPC mock only returns errors, so the deadline must fire");
    assert_eq!(r2_hits.load(Ordering::SeqCst), 1, "the R2 miss must not be retried");
    assert_eq!(hits_a.load(Ordering::Relaxed), 0, "the fallback still skips the generator");
    assert!(hits_b.load(Ordering::Relaxed) >= 1, "the RPC chain must take over after R2");

    ha.stop().unwrap();
    hb.stop().unwrap();
}

/// The R2 attempt gets only its [`R2_WITNESS_BUDGET_DIVISOR`] share of the remaining
/// budget: with R2 hung (the server accepts and never answers), the RPC fallback still
/// serves the witness inside the caller's original deadline. Goes red if the divisor
/// is removed or set to 1 — a hung R2 would then hold the entire deadline and leave
/// the fallback nothing.
#[tokio::test]
async fn fetch_witness_hung_r2_leaves_budget_for_the_rpc_fallback() {
    let (r2_endpoint, _r2_peak) = mock_r2_held(200, Duration::from_secs(30)).await;
    let (ha, url_a, hits_a) = scripted_witness_rpc(0, None).await;
    let (hb, url_b, hits_b) = scripted_witness_rpc(0, Some(fixture_wire())).await;
    let (rpc_client, cfg) = routing_fixture(&[url_a.as_str(), url_b.as_str()], true);
    let r2 = crate::r2_witness::test_support::source(&r2_endpoint);

    let budget = Duration::from_secs(2);
    let started = Instant::now();
    let result = fetch_witness(
        &rpc_client,
        &cfg,
        Some(&r2),
        Some(5000),
        5000,
        900,
        B256::ZERO,
        started + budget,
    )
    .await;
    let elapsed = started.elapsed();

    assert!(
        result.is_ok(),
        "the RPC fallback must deliver inside the original deadline: {:?}",
        result.err(),
    );
    assert!(elapsed < budget, "fetch must finish inside the deadline ({elapsed:?})");
    // The hung R2 attempt must have been held to (roughly) its share, no longer.
    assert!(
        elapsed >= budget / R2_WITNESS_BUDGET_DIVISOR - Duration::from_millis(100),
        "R2 gave up before its budget share was spent ({elapsed:?})"
    );
    assert_eq!(hits_a.load(Ordering::Relaxed), 0, "the fallback still skips the generator");
    assert!(hits_b.load(Ordering::Relaxed) >= 1, "the RPC chain must serve the witness");

    ha.stop().unwrap();
    hb.stop().unwrap();
}

/// A frontier R2 miss — the expected case, the uploader usually lags the generator —
/// falls through to the RPC chain with the generator first: exactly the pre-R2 shape,
/// at the cost of one fast 404.
#[tokio::test]
async fn fetch_witness_frontier_r2_miss_falls_to_the_generator() {
    let (r2_endpoint, r2_hits) = mock_r2(vec![(404, "<Code>NoSuchKey</Code>")]).await;
    let (ha, url_a, hits_a) = scripted_witness_rpc(0, Some(fixture_wire())).await;
    let (hb, url_b, hits_b) = scripted_witness_rpc(0, None).await;
    let (rpc_client, cfg) = routing_fixture(&[url_a.as_str(), url_b.as_str()], true);
    let r2 = crate::r2_witness::test_support::source(&r2_endpoint);

    let deadline = Instant::now() + Duration::from_secs(5);
    let result =
        fetch_witness(&rpc_client, &cfg, Some(&r2), Some(5000), 5000, 5000, B256::ZERO, deadline)
            .await;
    assert!(result.is_ok(), "generator must serve after the R2 miss: {:?}", result.err());
    assert_eq!(r2_hits.load(Ordering::SeqCst), 1, "the frontier probe is a single GET");
    assert!(hits_a.load(Ordering::Relaxed) >= 1, "the generator follows the R2 miss");
    assert_eq!(hits_b.load(Ordering::Relaxed), 0, "no gateway when the generator serves");

    ha.stop().unwrap();
    hb.stop().unwrap();
}

/// A stalled endpoint must not consume the whole witness stage. Replays the incident
/// shape: the generator misses (witness not generated yet), the chain rotates to
/// a gateway that accepts TCP and never answers, and the witness appears at the
/// generator moments later. The per-hop cap (`witness_per_attempt_timeout`) cuts the
/// stalled hop so the loop reaches round 1, where the generator serves inside the
/// original deadline. Goes red without the cap: `min(per_attempt = 20s, remaining)`
/// resolves to `remaining`, the stalled hop eats the entire budget, and round 1 never
/// happens — the caller sees a deadline instead of a witness.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn stalled_hop_is_capped_so_the_next_round_can_serve() {
    // Generator: "not generated yet" once, then serves (the file has been written).
    let (ha, url_gen, hits_gen) = scripted_witness_rpc(1, Some(fixture_wire())).await;
    // Gateway: accepts connections and never replies.
    let url_gw = test_support::hanging_url();

    let config = RpcClientConfig {
        rpc_retry: BackoffPolicy::new(Duration::from_millis(20), Duration::from_millis(40)),
        witness_per_attempt_timeout: Some(Duration::from_millis(300)),
        ..RpcClientConfig::trace_server()
    };
    let (rpc_client, cfg) = cap_fixture(&[url_gen.as_str(), url_gw.as_str()], config);

    // Frontier block: above the local tip, so the full chain (generator first) runs.
    let budget = Duration::from_secs(3);
    let started = Instant::now();
    let result = fetch_witness(
        &rpc_client,
        &cfg,
        None,
        Some(5000),
        5000,
        5001,
        B256::ZERO,
        started + budget,
    )
    .await;
    let elapsed = started.elapsed();

    assert!(result.is_ok(), "round 1 must serve inside the budget: {:?}", result.err());
    assert!(
        elapsed >= Duration::from_millis(300),
        "the stalled hop must be waited on up to its cap first ({elapsed:?})"
    );
    assert!(elapsed < budget, "the fetch must not ride the deadline ({elapsed:?})");
    assert!(
        hits_gen.load(Ordering::Relaxed) >= 2,
        "the generator must be asked again after the stalled hop was cut"
    );

    ha.stop().unwrap();
}

/// The hop cap must bind against what the stage actually has left, not the configured
/// full stage: an old-block clamp or a slow R2 pre-try can shrink the stage below the
/// static cap, and a cap that stops binding exactly there lets one stalled hop consume
/// the entire remainder. Here the stage is 1s while the configured cap is 6s — entry
/// halving must cut the stalled hop at ~0.5s so round 1 still fits. Goes red if the
/// effective cap is only `min(configured, remaining)`.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn hop_cap_tracks_the_shrunken_stage_budget() {
    let (ha, url_gen, hits_gen) = scripted_witness_rpc(1, Some(fixture_wire())).await;
    let url_gw = test_support::hanging_url();
    // A second fallback behind the stalled gateway: the halving reserve applies only
    // to hops with an untried provider remaining, so the stall must not sit last.
    let (hb, url_gw2, _hits_gw2) = scripted_witness_rpc(usize::MAX, None).await;

    let config = RpcClientConfig {
        rpc_retry: BackoffPolicy::new(Duration::from_millis(20), Duration::from_millis(40)),
        // Deliberately larger than the whole stage below: only the live-remaining
        // halving can save this fetch.
        witness_per_attempt_timeout: Some(Duration::from_secs(6)),
        ..RpcClientConfig::trace_server()
    };
    let (rpc_client, cfg) =
        cap_fixture(&[url_gen.as_str(), url_gw.as_str(), url_gw2.as_str()], config);

    let budget = Duration::from_secs(1);
    let started = Instant::now();
    let result = fetch_witness(
        &rpc_client,
        &cfg,
        None,
        Some(5000),
        5000,
        5001,
        B256::ZERO,
        started + budget,
    )
    .await;

    assert!(result.is_ok(), "round 1 must fit inside the shrunken stage: {:?}", result.err());
    assert!(started.elapsed() < budget, "must not ride the deadline ({:?})", started.elapsed());
    assert!(hits_gen.load(Ordering::Relaxed) >= 2, "round 1 must reach the generator");

    ha.stop().unwrap();
    hb.stop().unwrap();
}

/// The inter-round backoff may not consume everything the stage has left: held to half
/// the remainder, round 1 fits and the generator serves. Goes red against
/// `sleep.min(remaining)`, where the sleep wakes exactly at the deadline and forfeits
/// the retry it slept for.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn deadline_pressure_shortens_the_backoff_instead_of_sleeping_into_it() {
    let (ha, url_gen, hits_gen) = scripted_witness_rpc(1, Some(fixture_wire())).await;
    let url_gw = test_support::hanging_url();
    // A second fallback behind the stalled gateway keeps the stall mid-round, where
    // the halving reserve applies (the round's last hop takes the remainder whole).
    let (hb, url_gw2, _hits_gw2) = scripted_witness_rpc(usize::MAX, None).await;

    let config = RpcClientConfig {
        // Production-shaped backoff: larger than what round 0 leaves of the stage.
        rpc_retry: BackoffPolicy::new(Duration::from_millis(600), Duration::from_millis(800)),
        witness_per_attempt_timeout: Some(Duration::from_secs(6)),
        ..RpcClientConfig::trace_server()
    };
    let (rpc_client, cfg) =
        cap_fixture(&[url_gen.as_str(), url_gw.as_str(), url_gw2.as_str()], config);

    let budget = Duration::from_millis(800);
    let started = Instant::now();
    let result = fetch_witness(
        &rpc_client,
        &cfg,
        None,
        Some(5000),
        5000,
        5001,
        B256::ZERO,
        started + budget,
    )
    .await;

    assert!(
        result.is_ok(),
        "the shortened backoff must leave room for round 1: {:?}",
        result.err()
    );
    assert!(started.elapsed() < budget, "must not ride the deadline ({:?})", started.elapsed());
    assert!(hits_gen.load(Ordering::Relaxed) >= 2, "round 1 must reach the generator");

    ha.stop().unwrap();
    hb.stop().unwrap();
}

/// A slow-but-honest single witness endpoint must still succeed: with no rotation to
/// reserve for, every hop takes the remainder whole (bounded by the ceiling), so a
/// transfer longer than half the stage completes exactly as it did before the hop cap
/// existed. Goes red under unconditional halving: the serve time never fits the
/// shrinking half-windows and a currently-succeeding fetch becomes a deterministic
/// client-visible timeout.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn slow_honest_single_provider_survives_the_reserve() {
    let (ha, url, hits) =
        test_support::delayed_witness_rpc(Duration::from_millis(600), fixture_wire()).await;

    let config = RpcClientConfig {
        rpc_retry: BackoffPolicy::new(Duration::from_millis(20), Duration::from_millis(40)),
        witness_per_attempt_timeout: Some(Duration::from_secs(6)),
        ..RpcClientConfig::trace_server()
    };
    let (rpc_client, cfg) = cap_fixture(&[url.as_str()], config);

    let budget = Duration::from_secs(1);
    let started = Instant::now();
    let result = fetch_witness(
        &rpc_client,
        &cfg,
        None,
        Some(5000),
        5000,
        5001,
        B256::ZERO,
        started + budget,
    )
    .await;

    assert!(result.is_ok(), "a 600ms serve must fit a 1s stage: {:?}", result.err());
    assert_eq!(hits.load(Ordering::Relaxed), 1, "one attempt, served whole");

    ha.stop().unwrap();
}

/// The round's last hop takes the remainder whole: after the generator misses fast,
/// a fallback needing more than half of what is left must still be allowed to finish —
/// there is no further rotation to reserve for. Goes red under unconditional halving
/// (the serve is cut at the half-window and every retry gets less).
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn slow_honest_last_hop_takes_the_remainder() {
    let (ha, url_gen, _hits_gen) = scripted_witness_rpc(usize::MAX, None).await;
    let (hb, url_gw, hits_gw) =
        test_support::delayed_witness_rpc(Duration::from_millis(600), fixture_wire()).await;

    let config = RpcClientConfig {
        rpc_retry: BackoffPolicy::new(Duration::from_millis(20), Duration::from_millis(40)),
        witness_per_attempt_timeout: Some(Duration::from_secs(6)),
        ..RpcClientConfig::trace_server()
    };
    let (rpc_client, cfg) = cap_fixture(&[url_gen.as_str(), url_gw.as_str()], config);

    let budget = Duration::from_secs(1);
    let started = Instant::now();
    let result = fetch_witness(
        &rpc_client,
        &cfg,
        None,
        Some(5000),
        5000,
        5001,
        B256::ZERO,
        started + budget,
    )
    .await;

    assert!(result.is_ok(), "the last hop must get the whole remainder: {:?}", result.err());
    assert_eq!(hits_gw.load(Ordering::Relaxed), 1, "served on the first gateway attempt");

    ha.stop().unwrap();
    hb.stop().unwrap();
}

/// The band follows the chain tip, not how far this process has ingested. During a
/// catch-up the two diverge: with the DB at 4000 and the chain head known to be 5000,
/// block 4500 is 500 blocks — 500 seconds — below the head, so R2 is its primary source
/// and gets the historical half-share of the stage.
#[tokio::test]
async fn the_band_follows_the_chain_tip_not_the_ingested_tip() {
    let (r2_endpoint, _r2_hits) = mock_r2_held(200, Duration::from_millis(700)).await;
    let (ha, url_gen, hits_gen) = scripted_witness_rpc(0, Some(fixture_wire())).await;
    let (rpc_client, cfg) = routing_fixture(&[url_gen.as_str()], true);
    let r2 = crate::r2_witness::test_support::source(&r2_endpoint);

    let started = Instant::now();
    let result = fetch_witness(
        &rpc_client,
        &cfg,
        Some(&r2),
        Some(4000),
        5000,
        4500,
        B256::ZERO,
        started + Duration::from_secs(2),
    )
    .await;
    let elapsed = started.elapsed();

    assert!(result.is_ok(), "the RPC chain must serve after R2: {:?}", result.err());
    assert!(hits_gen.load(Ordering::Relaxed) >= 1, "the RPC chain must be reached");
    assert!(
        elapsed >= Duration::from_millis(400),
        "an overdue block must get the historical half-share ({elapsed:?}); cut this \
         early means the band read the ingested tip and judged it speculative",
    );
    assert!(
        elapsed < Duration::from_millis(900),
        "and still be cut at that share rather than waiting out the hung R2 ({elapsed:?})",
    );

    ha.stop().unwrap();
}

/// And it follows the chain even when only the DB knows where the chain is. `tip_hint`
/// is raised by by-number and tag resolutions alone, so a server asked only for block
/// hashes and transactions leaves it at `0` for its whole life — which would band every
/// block frontier, cut every historical probe to the speculative eighth, and keep real
/// bucket holes out of `kind="missing"` indefinitely. The DB tip carries it instead.
#[tokio::test]
async fn an_unraised_tip_hint_bands_on_the_db_tip_instead() {
    let (r2_endpoint, _r2_hits) = mock_r2_held(200, Duration::from_millis(700)).await;
    let (ha, url_gen, _hits_gen) = scripted_witness_rpc(0, Some(fixture_wire())).await;
    let (rpc_client, cfg) = routing_fixture(&[url_gen.as_str()], true);
    let r2 = crate::r2_witness::test_support::source(&r2_endpoint);

    let started = Instant::now();
    let result = fetch_witness(
        &rpc_client,
        &cfg,
        Some(&r2),
        Some(5000),
        0,
        4000,
        B256::ZERO,
        started + Duration::from_secs(2),
    )
    .await;
    let elapsed = started.elapsed();

    assert!(result.is_ok(), "the RPC chain must serve after R2: {:?}", result.err());
    assert!(
        elapsed >= Duration::from_millis(400),
        "a block 1000 below the DB tip must get the historical half-share ({elapsed:?}); \
         cut this early means an unraised tip hint banded it frontier",
    );

    ha.stop().unwrap();
}

/// The frontier probe runs on the speculative eighth of the stage, not the historical
/// half: with R2 held past the frontier slice, the probe is abandoned early and the
/// generator serves with most of the stage intact. Goes red with one shared divisor —
/// the held probe then burns half the stage before the chain starts.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn frontier_probe_gets_only_the_speculative_budget_share() {
    let (r2_endpoint, _r2_hits) = mock_r2_held(200, Duration::from_millis(700)).await;
    let (ha, url_gen, hits_gen) = scripted_witness_rpc(0, Some(fixture_wire())).await;
    let (rpc_client, cfg) = routing_fixture(&[url_gen.as_str()], true);
    let r2 = crate::r2_witness::test_support::source(&r2_endpoint);

    // On a 1s stage a speculative probe's slice is an eighth, where the historical
    // share would be a half. Both the tip itself and a block above it are speculative:
    // the uploader may not have reached either.
    for block_number in [5000, 6000] {
        let budget = Duration::from_millis(1600);
        let started = Instant::now();
        let result = fetch_witness(
            &rpc_client,
            &cfg,
            Some(&r2),
            Some(5000),
            5000,
            block_number,
            B256::ZERO,
            started + budget,
        )
        .await;
        let elapsed = started.elapsed();

        assert!(
            result.is_ok(),
            "the generator must serve block {block_number} after the probe: {:?}",
            result.err()
        );
        assert!(hits_gen.load(Ordering::Relaxed) >= 1, "the RPC chain must be reached");
        assert!(
            elapsed < Duration::from_millis(600),
            "a speculative probe must be cut at its eighth-share slice, not the \
             historical half (block {block_number}: {elapsed:?})"
        );
    }

    ha.stop().unwrap();
}

/// An operator's explicit `--rpc-per-attempt-timeout-ms` below the witness cap asked
/// for stalled attempts to be cut *sooner*; the witness cap is a ceiling and must not
/// quietly loosen it. With a 200ms global per-attempt, the stalled hop is cut at
/// ~200ms and the fetch completes far inside the second — not at the witness cap.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn explicit_per_attempt_timeout_stays_the_tighter_bound() {
    let (ha, url_gen, hits_gen) = scripted_witness_rpc(1, Some(fixture_wire())).await;
    let url_gw = test_support::hanging_url();

    let config = RpcClientConfig {
        rpc_retry: BackoffPolicy::new(Duration::from_millis(20), Duration::from_millis(40)),
        per_attempt_timeout: Duration::from_millis(200),
        witness_per_attempt_timeout: Some(Duration::from_secs(10)),
        ..RpcClientConfig::trace_server()
    };
    let (rpc_client, cfg) = cap_fixture(&[url_gen.as_str(), url_gw.as_str()], config);

    let started = Instant::now();
    let result = fetch_witness(
        &rpc_client,
        &cfg,
        None,
        Some(5000),
        5000,
        5001,
        B256::ZERO,
        started + Duration::from_secs(4),
    )
    .await;
    let elapsed = started.elapsed();

    assert!(result.is_ok(), "the fetch must succeed: {:?}", result.err());
    assert!(
        elapsed < Duration::from_secs(1),
        "the 200ms global per-attempt must cut the stalled hop, not the witness cap \
         ({elapsed:?})"
    );
    assert!(hits_gen.load(Ordering::Relaxed) >= 2, "round 1 must reach the generator");

    ha.stop().unwrap();
}

/// Old-block witness budget honors the configurable timeout and clamps to
/// `witness_timeout`.
#[test]
fn old_block_budget_is_configurable_and_clamped() {
    let mut cfg = WitnessFetchConfig::with_defaults(10);
    cfg.old_block_witness_timeout = Duration::from_secs(8);
    // New block (above tip / no tip): full witness_timeout.
    assert_eq!(witness_budget(None, 42, &cfg), Duration::from_secs(10));
    assert_eq!(witness_budget(Some(41), 42, &cfg), Duration::from_secs(10));
    // Old block (at/below tip): the configured old-block budget.
    assert_eq!(witness_budget(Some(42), 42, &cfg), Duration::from_secs(8));
    // Clamped: old-block budget can never exceed witness_timeout.
    cfg.old_block_witness_timeout = Duration::from_secs(30);
    assert_eq!(witness_budget(Some(42), 42, &cfg), Duration::from_secs(10));
}

/// `BlockNumberOrTag` / `BlockId` variants that `resolve_block_number` matches on.
/// Collapses `test_resolve_block_number_with_number`, `test_block_number_or_tag_variants`,
/// `test_earliest_tag_returns_zero`, `test_block_id_from_tag`, and
/// `test_block_id_from_safe_tag`.
#[test]
fn block_tag_and_id_variants() {
    assert!(matches!(BlockNumberOrTag::Number(12345), BlockNumberOrTag::Number(12345)));
    for tag in [
        BlockNumberOrTag::Number(100),
        BlockNumberOrTag::Latest,
        BlockNumberOrTag::Pending,
        BlockNumberOrTag::Earliest,
        BlockNumberOrTag::Finalized,
        BlockNumberOrTag::Safe,
    ] {
        assert!(matches!(BlockId::Number(tag), BlockId::Number(_)));
    }
}

/// Error-message + hash-display formatting used in log and RPC error strings.
#[test]
fn error_and_hash_formatting() {
    let hash = B256::ZERO;
    let non_canonical =
        DataProviderError::NonCanonicalBlock { block_hash: hash, block_number: 42 }.to_string();
    assert!(non_canonical.contains("not canonical") && non_canonical.contains("42"));

    let err = eyre::eyre!("Failed to fetch contract code {}: test error", hash).to_string();
    assert!(err.contains("Failed to fetch contract code") && err.contains("test error"));

    let display = format!("{hash}");
    assert!(display.starts_with("0x") && display.len() == 66);
}

/// `block_fetch_timeout` must bound the caller when the upstream hangs. We simulate a hang
/// by pointing the `RpcClient` at a TCP listener that accepts connections but never replies
/// — so `RpcClient`'s unbounded retry loop would otherwise loop forever. The timeout surfaces
/// as a user-facing error within a small multiple of `block_fetch_timeout`.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn get_block_data_surfaces_timeout_when_upstream_hangs() {
    // Bind to a real port that accepts but never responds — forces the RPC call to hang.
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let url = format!("http://{}/", listener.local_addr().unwrap());
    let _listener = listener;

    let provider = provider_at(&url, None);
    let start = std::time::Instant::now();
    let result =
        provider.get_block_data(B256::from([0x42; 32]), None, provider.fetch_deadline()).await;
    let elapsed = start.elapsed();

    let err = match result {
        Ok(_) => panic!("hanging upstream must surface as an error"),
        Err(e) => e,
    };
    assert!(
        matches!(err, DataProviderError::Timeout { stage: TimeoutStage::Block, .. }),
        "expected Timeout{{Block}}, got: {err:?}",
    );
    // Allow generous headroom for retry backoff + scheduling; ≤5s proves the unbounded loop
    // is actually bounded.
    assert!(elapsed < Duration::from_secs(5), "timeout must fire quickly; elapsed: {elapsed:?}");
}

/// Tag-resolution branches (`Latest`/`Pending`/`Finalized`/`Safe`) must be bounded by the
/// caller's deadline rather than retrying a stuck upstream forever.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn resolve_block_number_surfaces_timeout_when_upstream_hangs() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let url = format!("http://{addr}/");
    let _listener = listener;

    let provider = provider_at(&url, None);

    for tag in [
        BlockNumberOrTag::Latest,
        BlockNumberOrTag::Pending,
        BlockNumberOrTag::Finalized,
        BlockNumberOrTag::Safe,
    ] {
        let start = std::time::Instant::now();
        let deadline = Instant::now() + Duration::from_millis(300);
        let result = provider.resolve_block_number(tag, deadline).await;
        let elapsed = start.elapsed();

        let err = match result {
            Ok(n) => panic!("hanging upstream must surface as an error for {tag:?}, got {n:?}"),
            Err(e) => e,
        };
        assert!(
            matches!(err, DataProviderError::Timeout { stage: TimeoutStage::Block, .. }),
            "expected Timeout{{Block}} for {tag:?}, got: {err:?}",
        );
        assert!(
            elapsed < Duration::from_secs(5),
            "timeout must fire quickly for {tag:?}; elapsed: {elapsed:?}"
        );
    }
}

/// Upstream tags resolve in one `eth_getHeaderByNumber` — no separate
/// `eth_blockNumber` — returning that header's hash and feeding the tip hint;
/// `Pending` forwards `"latest"` upstream, while numeric/`Earliest` stay local
/// and return no binding.
#[tokio::test]
async fn tag_resolution_binds_hash_in_its_single_round_trip() {
    let tags = [
        BlockNumberOrTag::Latest,
        BlockNumberOrTag::Pending,
        BlockNumberOrTag::Finalized,
        BlockNumberOrTag::Safe,
    ];
    let (_handle, url, hits) = start_mock_rpc(200).await;
    let provider = provider_at(&url, None);
    let deadline = Instant::now() + Duration::from_secs(2);

    for (i, tag) in tags.into_iter().enumerate() {
        let resolved = provider.resolve_block_number(tag, deadline).await.unwrap();
        assert_eq!(resolved, (200, Some(consistent_header(200).hash)), "for {tag:?}");
        assert_eq!(hits.header_by_number.load(Ordering::Relaxed), i + 1, "one fetch, {tag:?}");
    }
    assert_eq!(hits.block_number.load(Ordering::Relaxed), 0, "no separate eth_blockNumber");
    assert_eq!(provider.tip_hint.load(Ordering::Relaxed), 200, "tags must feed the tip hint");

    let seven = provider.resolve_block_number(BlockNumberOrTag::Number(7), deadline).await;
    assert_eq!(seven.unwrap(), (7, None));
    let earliest = provider.resolve_block_number(BlockNumberOrTag::Earliest, deadline).await;
    assert_eq!(earliest.unwrap(), (0, None));
    assert_eq!(hits.header_by_number.load(Ordering::Relaxed), tags.len(), "numeric = local");
}

/// Only `finalized`-tag resolutions feed the canonical-hash memo; `latest`/`pending`/`safe`
/// must not. Pinned by stopping the upstream: a numeric resolution at that height
/// then serves from the memo or fails.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn only_finalized_tag_resolutions_feed_the_memo() {
    let (handle, url, _hits) = start_mock_rpc(200).await;
    let unfed = provider_at(&url, None);
    let fed = provider_at(&url, None);
    let deadline = Instant::now() + Duration::from_secs(2);

    for tag in [BlockNumberOrTag::Latest, BlockNumberOrTag::Pending, BlockNumberOrTag::Safe] {
        unfed.resolve_block_number(tag, deadline).await.unwrap();
    }
    let bound = fed.resolve_block_number(BlockNumberOrTag::Finalized, deadline).await.unwrap();
    assert_eq!(bound, (200, Some(consistent_header(200).hash)));

    handle.stop().unwrap();
    let deadline = Instant::now() + Duration::from_millis(300);
    assert_eq!(
        fed.resolve_canonical_hash(200, deadline).await.unwrap(),
        consistent_header(200).hash,
        "the finalized binding must serve from the memo with the upstream gone"
    );
    let deadline = Instant::now() + Duration::from_millis(300);
    assert!(
        unfed.resolve_canonical_hash(200, deadline).await.is_err(),
        "latest/pending/safe resolutions must not memoize"
    );
}

/// `verify_canonical_hash` peeks `BlockDataCache` without mutating cache stats (skipping
/// `eth_getHeaderByHash`), rejects non-canonical hashes with `NonCanonicalBlock`, and
/// fast-fails unknown hashes with `BlockNotFound` on a single `null` upstream response.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn verify_canonical_hash_tiers_and_errors() {
    use std::sync::atomic::AtomicUsize;

    let tip = 200;
    let canonical = consistent_header(tip);
    let mut orphan = canonical.clone();
    orphan.inner.extra_data = alloy_primitives::Bytes::from_static(b"orphan");
    let orphan_hash = orphan.hash_slow();
    orphan.hash = orphan_hash;
    let missing = B256::repeat_byte(0xde);

    let by_hash_hits = Arc::new(AtomicUsize::new(0));
    let (srv, url) = stateless_test_utils::mock_rpc::serve(
        (canonical.clone(), orphan, Arc::clone(&by_hash_hits)),
        |module| {
            module
                .register_method("eth_getHeaderByNumber", |_, (canon, _, _), _| {
                    Ok::<_, jsonrpsee::types::ErrorObjectOwned>(canon.clone())
                })
                .unwrap();
            module
                .register_method("eth_getHeaderByHash", |params, (canon, orphan, hits), _| {
                    hits.fetch_add(1, Ordering::Relaxed);
                    let (h,): (B256,) = params.parse().unwrap();
                    let header = if h == canon.hash {
                        Some(canon.clone())
                    } else if h == orphan.hash {
                        Some(orphan.clone())
                    } else {
                        None
                    };
                    Ok::<_, jsonrpsee::types::ErrorObjectOwned>(header)
                })
                .unwrap();
        },
    )
    .await;

    let mut cached_data = test_support::fixture_block_data();
    cached_data.block.header.inner.number = tip;
    cached_data.block.header.hash = canonical.hash;
    let cache = Arc::new(BlockDataCache::new(64 * 1024 * 1024));
    cache.insert(canonical.hash, Arc::new(cached_data));

    let provider = provider_with_tiers(
        &url,
        None,
        Some(Arc::clone(&cache)),
        test_support::noop_contract_cache(),
    );
    let deadline = Instant::now() + Duration::from_secs(5);

    // 1. RAM-cached canonical hash skips `eth_getHeaderByHash` and leaves cache stats untouched.
    assert_eq!(provider.verify_canonical_hash(canonical.hash, deadline).await.unwrap(), tip);
    assert_eq!((cache.stats().hits, cache.stats().misses), (0, 0));
    assert_eq!(by_hash_hits.load(Ordering::Relaxed), 0);

    // 2. Orphan hash resolves its height upstream and fails with `NonCanonicalBlock`.
    let err = provider.verify_canonical_hash(orphan_hash, deadline).await.unwrap_err();
    assert!(
        matches!(
            err,
            DataProviderError::NonCanonicalBlock { block_hash, block_number }
                if block_hash == orphan_hash && block_number == tip
        ),
        "expected NonCanonicalBlock, got {err:?}"
    );

    // 3. Unknown hash fast-fails with `BlockNotFound` on a single `null` response.
    by_hash_hits.store(0, Ordering::Relaxed);
    let start = Instant::now();
    let err = provider.verify_canonical_hash(missing, deadline).await.unwrap_err();
    assert!(matches!(err, DataProviderError::BlockNotFound(h) if h == missing), "got {err:?}");
    assert_eq!(by_hash_hits.load(Ordering::Relaxed), 1, "must not retry null header");
    assert!(start.elapsed() < Duration::from_secs(1), "must fast-fail, took {:?}", start.elapsed());
    srv.stop().unwrap();
}

/// Helper that builds a synthetic `BlockData` stamped with `(number, hash)` for RAM-cache seeding.
fn cached_block_at(number: u64, hash: B256) -> Arc<BlockData> {
    let mut data = test_support::fixture_block_data();
    data.block.header.inner.number = number;
    data.block.header.hash = hash;
    Arc::new(data)
}

/// During a reorg window where `ServerDB` still holds `H_old` at height 199 (`db_tip = 200`),
/// `verify_canonical_hash` must skip the shallow local DB and verify against upstream — even
/// when `tip_hint` has moved past `db_tip + CANONICAL_MEMO_MIN_DEPTH` (simulating lagging sync):
/// - `H_new` is accepted as canonical (`Ok(199)`), not misclassified against stale `ServerDB`.
/// - `H_old` is rejected with `NonCanonicalBlock` even when cached in `BlockDataCache`.
/// - By-number `resolve_canonical_hash` keeps its local-DB preference unchanged.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn verify_canonical_hash_skips_shallow_db_during_reorg_even_when_tip_hint_leads() {
    use std::sync::atomic::AtomicUsize;

    use stateless_core::{ChainStore, db::BlockMeta};

    use crate::server_db::test_support::make_block_meta;

    let canonical_new = consistent_header(199);
    let mut orphan_old = canonical_new.clone();
    orphan_old.inner.extra_data = alloy_primitives::Bytes::from_static(b"reorged-old");
    orphan_old.hash = orphan_old.hash_slow();

    let dir = tempfile::tempdir().unwrap();
    let server_db = Arc::new(crate::server_db::ServerDB::new(dir.path().join("t.redb")).unwrap());
    let stale_199 = BlockMeta { block_hash: orphan_old.hash, ..make_block_meta(199) };
    ChainStore::advance_chain(&*server_db, &[stale_199, make_block_meta(200)]).unwrap();

    let by_hash_hits = Arc::new(AtomicUsize::new(0));
    let by_number_hits = Arc::new(AtomicUsize::new(0));
    let (srv, url) = stateless_test_utils::mock_rpc::serve(
        (canonical_new.clone(), Arc::clone(&by_hash_hits), Arc::clone(&by_number_hits)),
        |module| {
            module
                .register_method("eth_getHeaderByNumber", |_, (canon, _, num_hits), _| {
                    num_hits.fetch_add(1, Ordering::Relaxed);
                    Ok::<_, jsonrpsee::types::ErrorObjectOwned>(canon.clone())
                })
                .unwrap();
            module
                .register_method("eth_getHeaderByHash", |params, (canon, hash_hits, _), _| {
                    hash_hits.fetch_add(1, Ordering::Relaxed);
                    let (h,): (B256,) = params.parse().unwrap();
                    let header = (h == canon.hash).then(|| canon.clone());
                    Ok::<_, jsonrpsee::types::ErrorObjectOwned>(header)
                })
                .unwrap();
        },
    )
    .await;

    let cache = Arc::new(BlockDataCache::new(64 * 1024 * 1024));
    cache.insert(orphan_old.hash, cached_block_at(199, orphan_old.hash));

    let provider = provider_with_tiers(
        &url,
        Some(Arc::clone(&server_db) as Arc<dyn BlockStore>),
        Some(cache),
        test_support::noop_contract_cache(),
    );
    // Upstream advanced well past `db_tip + CANONICAL_MEMO_MIN_DEPTH` while sync stayed at 200.
    // The DB trust gate must anchor strictly on `db_tip`, never on `tip_hint`.
    provider.observe_tip(300);

    let deadline = Instant::now() + Duration::from_secs(5);
    assert_eq!(provider.verify_canonical_hash(canonical_new.hash, deadline).await.unwrap(), 199);
    assert_eq!(by_hash_hits.load(Ordering::Relaxed), 1);
    assert_eq!(by_number_hits.load(Ordering::Relaxed), 1);

    // Clear the upstream-populated memo so the `H_old` check must also bypass `ServerDB` itself.
    provider.canonical_hash_memo.clear();
    let err = provider.verify_canonical_hash(orphan_old.hash, deadline).await.unwrap_err();
    assert!(
        matches!(
            err,
            DataProviderError::NonCanonicalBlock { block_hash, block_number }
                if block_hash == orphan_old.hash && block_number == 199
        ),
        "expected NonCanonicalBlock for stale cached orphan, got {err:?}"
    );
    assert_eq!(by_hash_hits.load(Ordering::Relaxed), 1, "cached orphan skips eth_getHeaderByHash");
    assert_eq!(by_number_hits.load(Ordering::Relaxed), 2);

    // By-number lookups keep preferring the local canonical window.
    assert_eq!(provider.resolve_canonical_hash(199, deadline).await.unwrap(), orphan_old.hash);
    assert_eq!(by_number_hits.load(Ordering::Relaxed), 2);
    srv.stop().unwrap();
}

/// Deep-finalized `ServerDB` rows (`block_num < db_tip - CANONICAL_MEMO_MIN_DEPTH`) still answer
/// `verify_canonical_hash` without hitting upstream, while the exact boundary
/// (`db_tip - CANONICAL_MEMO_MIN_DEPTH`) falls through to upstream.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn verify_canonical_hash_trusts_deep_finalized_db_and_respects_boundary() {
    use std::sync::atomic::AtomicUsize;

    use stateless_core::{ChainStore, db::BlockMeta};

    use crate::server_db::test_support::make_block_meta;

    let deep_num = 50u64;
    let boundary_num = 200u64 - CANONICAL_MEMO_MIN_DEPTH;
    let deep_header = consistent_header(deep_num);
    let boundary_upstream = consistent_header(boundary_num);
    let mut boundary_db = boundary_upstream.clone();
    boundary_db.inner.extra_data = alloy_primitives::Bytes::from_static(b"stale-boundary");
    boundary_db.hash = boundary_db.hash_slow();

    let dir = tempfile::tempdir().unwrap();
    let server_db = Arc::new(crate::server_db::ServerDB::new(dir.path().join("t.redb")).unwrap());
    ChainStore::advance_chain(
        &*server_db,
        &[
            BlockMeta { block_hash: deep_header.hash, ..make_block_meta(deep_num) },
            BlockMeta { block_hash: boundary_db.hash, ..make_block_meta(boundary_num) },
            make_block_meta(200),
        ],
    )
    .unwrap();

    let by_number_hits = Arc::new(AtomicUsize::new(0));
    let (srv, url) = stateless_test_utils::mock_rpc::serve(
        (boundary_upstream.clone(), Arc::clone(&by_number_hits)),
        |module| {
            module
                .register_method("eth_getHeaderByNumber", |_, (hdr, hits), _| {
                    hits.fetch_add(1, Ordering::Relaxed);
                    Ok::<_, jsonrpsee::types::ErrorObjectOwned>(hdr.clone())
                })
                .unwrap();
        },
    )
    .await;

    let cache = Arc::new(BlockDataCache::new(64 * 1024 * 1024));
    cache.insert(deep_header.hash, cached_block_at(deep_num, deep_header.hash));
    cache.insert(boundary_db.hash, cached_block_at(boundary_num, boundary_db.hash));

    let provider = provider_with_tiers(
        &url,
        Some(Arc::clone(&server_db) as Arc<dyn BlockStore>),
        Some(cache),
        test_support::noop_contract_cache(),
    );

    // Exact boundary (`136 == 200 - 64`) must not trust `ServerDB`.
    let deadline = Instant::now() + Duration::from_secs(5);
    let err = provider.verify_canonical_hash(boundary_db.hash, deadline).await.unwrap_err();
    assert!(
        matches!(
            err,
            DataProviderError::NonCanonicalBlock { block_hash, block_number }
                if block_hash == boundary_db.hash && block_number == boundary_num
        ),
        "expected boundary height to check upstream, got {err:?}"
    );
    assert_eq!(by_number_hits.load(Ordering::Relaxed), 1);

    // Stop upstream completely: deep-finalized height `50 < 200 - 64` resolves purely via DB.
    srv.stop().unwrap();
    let deadline = Instant::now() + Duration::from_millis(500);
    assert_eq!(provider.verify_canonical_hash(deep_header.hash, deadline).await.unwrap(), deep_num);
    assert_eq!(by_number_hits.load(Ordering::Relaxed), 1);
}

/// With `block_data_cache = None`, `verify_canonical_hash`:
/// 1. Coalesces concurrent `eth_getHeaderByHash` misses for a deep-finalized block into one RPC,
///    respects a shorter waiter deadline without aborting the primary, and serves repeat lookups
///    with zero upstream RPCs via `block_hash_to_number` + `canonical_hash_memo`.
/// 2. Coalesces concurrent misses for an unknown hash into one RPC returning `BlockNotFound` to all
///    waiters without caching a negative entry in `block_hash_to_number`.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn verify_canonical_hash_caches_hash_to_number_and_coalesces_misses() {
    use std::sync::atomic::{AtomicBool, AtomicUsize};

    use tokio::sync::Notify;

    let deep = consistent_header(50);
    let unknown = B256::repeat_byte(0xaa);
    let deep_hits = Arc::new(AtomicUsize::new(0));
    let unknown_hits = Arc::new(AtomicUsize::new(0));
    let gate_enabled = Arc::new(AtomicBool::new(true));
    let started = Arc::new(Notify::new());
    let release = Arc::new(Notify::new());

    let (srv, url) = stateless_test_utils::mock_rpc::serve(
        (
            deep.clone(),
            Arc::clone(&deep_hits),
            Arc::clone(&unknown_hits),
            Arc::clone(&gate_enabled),
            Arc::clone(&started),
            Arc::clone(&release),
        ),
        |module| {
            module
                .register_method("eth_blockNumber", |_, _, _| {
                    Ok::<_, jsonrpsee::types::ErrorObjectOwned>(format!("{:#x}", 500u64))
                })
                .unwrap();
            module
                .register_method("eth_getHeaderByNumber", |_, (deep, _, _, _, _, _), _| {
                    Ok::<_, jsonrpsee::types::ErrorObjectOwned>(deep.clone())
                })
                .unwrap();
            module
                .register_async_method("eth_getHeaderByHash", |params, ctx, _| async move {
                    let (h,): (B256,) = params.parse().unwrap();
                    let header = if h == ctx.0.hash {
                        ctx.1.fetch_add(1, Ordering::Relaxed);
                        Some(ctx.0.clone())
                    } else {
                        ctx.2.fetch_add(1, Ordering::Relaxed);
                        None
                    };
                    if ctx.3.load(Ordering::Relaxed) {
                        let released = ctx.5.notified();
                        tokio::pin!(released);
                        released.as_mut().enable();
                        ctx.4.notify_one();
                        released.await;
                    }
                    Ok::<_, jsonrpsee::types::ErrorObjectOwned>(header)
                })
                .unwrap();
        },
    )
    .await;

    let provider = Arc::new(provider_with(&url, None));
    let long_deadline = || Instant::now() + Duration::from_secs(5);

    // 1. Concurrent lookup for a deep-finalized block coalesces into one `eth_getHeaderByHash`.
    let primary = {
        let p = Arc::clone(&provider);
        let h = deep.hash;
        tokio::spawn(async move { p.verify_canonical_hash(h, long_deadline()).await })
    };
    started.notified().await;

    let waiters: Vec<_> = (0..3)
        .map(|_| {
            let p = Arc::clone(&provider);
            let h = deep.hash;
            tokio::spawn(async move { p.verify_canonical_hash(h, long_deadline()).await })
        })
        .collect();
    // Wait until all 3 waiters have cloned the shared future (primary + map + 3 waiters = 5).
    tokio::time::timeout(Duration::from_secs(2), async {
        while provider.hash_number_in_flight.get(&deep.hash).and_then(|e| e.strong_count()) !=
            Some(5)
        {
            tokio::task::yield_now().await;
        }
    })
    .await
    .expect("waiters must coalesce onto the in-flight entry");

    // A short-deadline waiter times out on its own budget without cancelling the primary.
    let short_err = provider
        .verify_canonical_hash(deep.hash, Instant::now() + Duration::from_millis(50))
        .await
        .unwrap_err();
    assert!(
        matches!(short_err, DataProviderError::Timeout { stage: TimeoutStage::Block, .. }),
        "expected waiter deadline timeout, got {short_err:?}"
    );

    release.notify_waiters();
    assert_eq!(primary.await.unwrap().unwrap(), 50);
    for w in waiters {
        assert_eq!(w.await.unwrap().unwrap(), 50);
    }
    assert_eq!(deep_hits.load(Ordering::Relaxed), 1, "concurrent misses must coalesce into 1 RPC");
    assert!(provider.hash_number_in_flight.is_empty());

    // 2. Concurrent lookup for an unknown hash coalesces into 1 RPC and does not poison the cache.
    let unknown_primary = {
        let p = Arc::clone(&provider);
        tokio::spawn(async move { p.verify_canonical_hash(unknown, long_deadline()).await })
    };
    started.notified().await;

    let unknown_waiters: Vec<_> = (0..3)
        .map(|_| {
            let p = Arc::clone(&provider);
            tokio::spawn(async move { p.verify_canonical_hash(unknown, long_deadline()).await })
        })
        .collect();
    tokio::time::timeout(Duration::from_secs(2), async {
        while provider.hash_number_in_flight.get(&unknown).and_then(|e| e.strong_count()) != Some(5)
        {
            tokio::task::yield_now().await;
        }
    })
    .await
    .expect("unknown-hash waiters must coalesce onto the in-flight entry");

    release.notify_waiters();
    for res in std::iter::once(unknown_primary.await.unwrap())
        .chain(futures::future::join_all(unknown_waiters).await.into_iter().map(Result::unwrap))
    {
        let err = res.unwrap_err();
        assert!(matches!(err, DataProviderError::BlockNotFound(h) if h == unknown), "got {err:?}");
    }
    assert_eq!(unknown_hits.load(Ordering::Relaxed), 1, "unknown misses must coalesce into 1 RPC");
    assert!(provider.block_hash_to_number.get(&unknown).is_none());
    assert!(provider.hash_number_in_flight.is_empty());

    // A subsequent lookup for the unknown hash still hits upstream (no negative cache entry).
    gate_enabled.store(false, Ordering::Relaxed);
    let err = provider.verify_canonical_hash(unknown, long_deadline()).await.unwrap_err();
    assert!(matches!(err, DataProviderError::BlockNotFound(h) if h == unknown), "got {err:?}");
    assert_eq!(unknown_hits.load(Ordering::Relaxed), 2);

    // 3. With upstream stopped and `block_data_cache = None`, repeat verification of the
    //    deep-finalized hash makes zero upstream RPCs (hits `block_hash_to_number` + memo).
    srv.stop().unwrap();
    let deadline = Instant::now() + Duration::from_millis(500);
    assert_eq!(provider.verify_canonical_hash(deep.hash, deadline).await.unwrap(), 50);
    assert_eq!(deep_hits.load(Ordering::Relaxed), 1);
}

/// A supplied `known_number` skips the fetch pipeline's number-discovery header
/// fetch; the raw by-hash entry still pays it. The fetch times out at the unserved
/// witness/block stages — only the per-method counters matter.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn known_number_skips_header_discovery() {
    let (_handle, url, hits) = start_mock_rpc(200).await;
    let provider = provider_with(&url, None);
    let hash = B256::from([9u8; 32]);

    let deadline = Instant::now() + Duration::from_millis(300);
    let err = provider
        .get_block_data(hash, Some(200), deadline)
        .await
        .err()
        .expect("unserved witness/block stages must time out");
    assert!(matches!(err, DataProviderError::Timeout { .. }), "got: {err:?}");
    assert_eq!(hits.header_by_hash.load(Ordering::Relaxed), 0, "skips header discovery");
    assert_eq!(hits.header_by_number.load(Ordering::Relaxed), 0, "skips header-by-number");

    let deadline = Instant::now() + Duration::from_millis(300);
    let err = provider
        .get_block_data(hash, None, deadline)
        .await
        .err()
        .expect("unserved witness/block stages must time out");
    assert!(matches!(err, DataProviderError::Timeout { .. }), "got: {err:?}");
    assert_eq!(hits.header_by_hash.load(Ordering::Relaxed), 1, "by-hash entry still pays it");
}

/// Structural assertion for the typed drift failure.
fn assert_drift_error(err: &DataProviderError, ctx: &str) {
    assert!(
        matches!(err, DataProviderError::Internal(_)) &&
            err.to_string().contains("not the supplied"),
        "{ctx}: expected the drift error, got: {err:?}"
    );
}

/// Provider over a [`block_and_witness_rpc`] mock serving the first paired fixture
/// block; `serve_witness` picks the witness-source shape (no hash filter vs always
/// missing).
async fn drift_fixture(
    serve_witness: bool,
) -> (jsonrpsee::server::ServerHandle, DataProvider, u64, B256) {
    let (block, _witness, contract_cache) = fixture_block_and_cache();
    let (number, hash) = (block.header.number, block.header.hash);
    let wire = serve_witness.then(|| test_support::fixture_wire().2);
    let (handle, url) = block_and_witness_rpc(block, wire).await;
    (handle, provider_with_tiers(&url, None, None, contract_cache), number, hash)
}

/// A `known_number` the fetched block's header disagrees with must fail, not serve —
/// the mock witness source has no hash filter, so only the cross-check stands in the
/// way. Matching pair = success control.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn drifted_known_number_fails_instead_of_serving() {
    let (handle, provider, number, hash) = drift_fixture(true).await;

    let deadline = Instant::now() + Duration::from_secs(5);
    let data = provider
        .get_block_data(hash, Some(number), deadline)
        .await
        .expect("a consistent (number, hash) pair must serve");
    assert_eq!(data.block.header.number, number);

    let deadline = Instant::now() + Duration::from_secs(5);
    let err = provider
        .get_block_data(hash, Some(number + 1), deadline)
        .await
        .err()
        .expect("a drifted known_number must fail, not serve");
    assert_drift_error(&err, "no-hash-filter source");
    handle.stop().unwrap();
}

/// Against a hash-filtering witness source a drifted pair can only miss until the
/// witness deadline; the block arm's cross-check must cancel it — typed drift error
/// in block-fetch time.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn drifted_known_number_cancels_the_doomed_witness_fetch() {
    let (handle, provider, number, hash) = drift_fixture(false).await;

    let started = Instant::now();
    let err = provider
        .get_block_data(hash, Some(number + 1), started + Duration::from_secs(8))
        .await
        .err()
        .expect("a drifted known_number must fail");
    let elapsed = started.elapsed();
    assert_drift_error(&err, "hash-filtering source");
    assert!(elapsed < Duration::from_secs(3), "witness arm not cancelled ({elapsed:?})");
    handle.stop().unwrap();
}

/// Warm memory/DB hits fail a drifted pair exactly like the cold fetch (the hanging
/// upstream proves no network is needed); the matching pair serves on both tiers.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn drifted_known_number_fails_on_warm_tiers_too() {
    let (block, witness, contract_cache) = fixture_block_and_cache();
    let (number, hash) = (block.header.number, block.header.hash);

    let cache = Arc::new(BlockDataCache::new(1024 * 1024 * 1024));
    cache
        .insert(hash, Arc::new(BlockData::new(block.clone(), witness.clone(), HashMap::default())));
    let memory = provider_with_tiers(
        &test_support::hanging_url(),
        None,
        Some(cache),
        Arc::clone(&contract_cache),
    );
    let store =
        Arc::new(StubBlockStore { block_data: Some((block, witness)), ..Default::default() });
    let db = provider_with_tiers(
        &test_support::hanging_url(),
        Some(store as Arc<dyn BlockStore>),
        None,
        contract_cache,
    );

    for (provider, tier) in [(&memory, "memory"), (&db, "db")] {
        let deadline = Instant::now() + Duration::from_millis(300);
        let err = provider
            .get_block_data(hash, Some(number + 1), deadline)
            .await
            .err()
            .unwrap_or_else(|| panic!("drifted pair must fail on the {tier} tier"));
        assert_drift_error(&err, tier);
        let deadline = Instant::now() + Duration::from_millis(300);
        let data = provider
            .get_block_data(hash, Some(number), deadline)
            .await
            .unwrap_or_else(|e| panic!("the matching pair must serve on the {tier} tier: {e:?}"));
        assert_eq!(data.block.header.number, number);
    }
}

/// The DB tier rejects a drifted pair off the stored header before contract
/// resolution can burn the deadline upstream: with an empty contract cache and a
/// hanging upstream, the typed drift error must land instead of a timeout.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn db_tier_drift_fails_before_contract_resolution() {
    let (block, witness, _) = test_support::fixture_parts();
    let (number, hash) = (block.header.number, block.header.hash);
    let store =
        Arc::new(StubBlockStore { block_data: Some((block, witness)), ..Default::default() });
    let provider = provider_with_tiers(
        &test_support::hanging_url(),
        Some(store as Arc<dyn BlockStore>),
        None,
        test_support::noop_contract_cache(),
    );

    let started = Instant::now();
    let err = provider
        .get_block_data(hash, Some(number + 1), started + Duration::from_secs(2))
        .await
        .err()
        .expect("a drifted pair must fail");
    assert_drift_error(&err, "db tier with a cold contract cache");
    assert!(
        started.elapsed() < Duration::from_secs(1),
        "must fail before contract resolution reaches upstream"
    );
}

/// Cancellation of the primary fetch task (e.g. client disconnect) must not leak an
/// entry in `in_flight` — the `InFlightGuard` removes it via `Drop` on unwind. Without
/// the guard the `Shared<_>` stays pinned in the map and its cached `Arc<BlockData>`
/// leaks until the process exits.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn in_flight_entry_cleaned_up_on_task_cancellation() {
    // Hanging upstream: TCP connections accepted but never replied to, so the primary
    // parks at `shared.await` inside `fetch_block_data_single_flight`.
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let url = format!("http://{addr}/");

    let rpc_client = Arc::new(
        RpcClient::new_with_config(&[&url], &[&url], RpcClientConfig::trace_server(), None)
            .unwrap(),
    );
    // Generous deadline so the task is cancelled *by us*, not by the deadline firing.
    let provider = Arc::new(DataProvider::new(
        rpc_client,
        None,
        None,
        test_support::noop_contract_cache(),
        WitnessFetchConfig::with_defaults(DEFAULT_WITNESS_TIMEOUT_SECS),
        Duration::from_secs(60),
        1024,
    ));

    let block_hash = B256::from([0xAB; 32]);
    let handle = {
        let provider = Arc::clone(&provider);
        tokio::spawn(async move {
            provider.get_block_data(block_hash, None, provider.fetch_deadline()).await
        })
    };

    // Give the spawned task enough scheduling turns to reach `shared.await` and register
    // the `in_flight` entry. 200 ms is generous vs the ~10 µs it takes to reach the park.
    tokio::time::sleep(Duration::from_millis(200)).await;
    assert_eq!(provider.in_flight.len(), 1, "primary should have registered itself in in_flight");

    // Cancel the task. `.await` on the handle returns once the task is fully dropped,
    // by which point our `InFlightGuard::drop` has run.
    handle.abort();
    let _ = handle.await;

    assert!(
        provider.in_flight.is_empty(),
        "InFlightGuard must remove the entry on cancellation; map={:?}",
        provider.in_flight.len(),
    );
}

/// `eyre::Error` auto-converts into `DataProviderError::Internal` via `#[from]` so call
/// sites can keep using `?` for transport / decode errors without explicit wrapping.
#[test]
fn internal_from_eyre_conversion() {
    fn boundary() -> DataProviderResult<()> {
        Err(eyre::eyre!("downstream error"))?
    }
    let err = boundary().unwrap_err();
    assert!(matches!(err, DataProviderError::Internal(_)));
}

/// `RpcDeadlineExceeded` from the witness stage lands on `Timeout { Witness, .. }`; any
/// other RPC method on `Timeout { Block, .. }`. Keeps the "witness vs block stage"
/// distinction that drove the old `WitnessTimeout`/`BlockFetchTimeout` split without
/// needing separate enum variants.
#[test]
fn rpc_deadline_maps_to_correct_stage() {
    let witness_err: DataProviderError = RpcDeadlineExceeded {
        method: stateless_common::RpcMethod::MegaGetBlockWitness,
        elapsed: Duration::from_secs(3),
    }
    .into();
    assert!(matches!(witness_err, DataProviderError::Timeout { stage: TimeoutStage::Witness, .. }));

    let block_err: DataProviderError = RpcDeadlineExceeded {
        method: stateless_common::RpcMethod::EthGetBlock,
        elapsed: Duration::from_secs(13),
    }
    .into();
    assert!(matches!(block_err, DataProviderError::Timeout { stage: TimeoutStage::Block, .. }));
}

/// A range failure is a wiring bug: it must land on `Internal`, never on the
/// `deadline_witness` alarm's `Timeout { Witness }` (rationale at the `From` impl). The
/// deadline arm is asserted too — it is the delegation that keeps that alarm working.
#[test]
fn witness_range_failure_is_internal_not_a_witness_timeout() {
    let range_err: DataProviderError =
        WitnessFetchError::NoProviderInRange { skip: 2, configured: 1 }.into();
    assert!(matches!(range_err, DataProviderError::Internal(_)), "got {range_err:?}");

    let deadline_err: DataProviderError = WitnessFetchError::Deadline(RpcDeadlineExceeded {
        method: stateless_common::RpcMethod::MegaGetBlockWitness,
        elapsed: Duration::from_secs(3),
    })
    .into();
    assert!(matches!(
        deadline_err,
        DataProviderError::Timeout { stage: TimeoutStage::Witness, .. }
    ));
}
