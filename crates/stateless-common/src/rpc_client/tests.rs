use std::{
    collections::HashMap,
    sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    },
    time::Duration,
};

use alloy_primitives::BlockHash;
use jsonrpsee::{server::ServerHandle, types::ErrorObjectOwned};
use stateless_core::{
    PipelineConfig, block_fetcher,
    db::{BlockMeta, StoreResult},
    find_divergence_point,
    pipeline::{BlockFetcher, DivergenceLookups},
};
use stateless_test_utils::{
    fixtures::TestFixtures,
    mock_rpc::{consistent_header, header_stub, parse_hex_u64, serve},
};
use tokio_util::sync::CancellationToken;

use super::*;
use crate::witness_encoding::WITNESS_RESPONSE_VERSION_PREFIX;

const LOCALHOST_A: &str = "http://localhost:8545";
const LOCALHOST_B: &str = "http://localhost:8546";

/// Test wrapper that implements BlockFetcher by delegating to RpcClient.
struct TestFetcher(RpcClient);

impl BlockFetcher for TestFetcher {
    type Output = ();
    async fn fetch(&self, _: u64) -> eyre::Result<()> {
        unimplemented!("not used")
    }
    async fn latest_block_number(&self) -> eyre::Result<u64> {
        Ok(self.0.get_latest_block_number().await)
    }
    async fn block_hash(&self, n: u64) -> eyre::Result<BlockHash> {
        Ok(self.0.get_block_hash(n).await)
    }
    async fn latest_block_meta(&self) -> eyre::Result<BlockMeta> {
        unimplemented!("not used")
    }
}

fn client_at(url: &str) -> RpcClient {
    RpcClient::new(&[url], &[url]).unwrap()
}

fn fetcher_at(url: &str) -> Arc<TestFetcher> {
    Arc::new(TestFetcher(client_at(url)))
}

fn err_obj(msg: &'static str) -> ErrorObjectOwned {
    ErrorObjectOwned::owned::<()>(-32000, msg, None)
}

/// Serves `eth_getHeaderByNumber` with headers derived from `hashes`.
async fn start_mock_rpc(hashes: HashMap<u64, BlockHash>) -> (ServerHandle, String) {
    serve(hashes, |m| {
        m.register_method("eth_getHeaderByNumber", |params, ctx, _| {
            let (hex,): (String,) = params.parse().unwrap();
            let n = parse_hex_u64(&hex);
            Ok::<_, ErrorObjectOwned>(header_stub(n, ctx.get(&n).copied().unwrap_or_default()))
        })
        .unwrap();
    })
    .await
}

/// Serves `eth_blockNumber` returning `latest`; fails the first `fail_first` calls.
/// Returns the hit counter so tests can inspect per-endpoint call counts.
async fn start_counting_block_number_rpc(
    latest: u64,
    fail_first: usize,
) -> (ServerHandle, String, Arc<AtomicUsize>) {
    let hits = Arc::new(AtomicUsize::new(0));
    let (handle, url) = serve((latest, fail_first, hits.clone()), |m| {
        m.register_method("eth_blockNumber", |_p, (latest, fail_first, hits), _| {
            if hits.fetch_add(1, Ordering::Relaxed) < *fail_first {
                Err::<String, _>(err_obj("synthetic failure"))
            } else {
                Ok(format!("0x{:x}", *latest))
            }
        })
        .unwrap();
    })
    .await;
    (handle, url, hits)
}

/// Shortcut for tests that don't care about per-endpoint hit counts.
async fn start_block_number_rpc(latest: u64) -> (ServerHandle, String) {
    let (h, u, _) = start_counting_block_number_rpc(latest, 0).await;
    (h, u)
}

/// Builds paired local/remote hash maps that agree on `earliest..=diverge_at` and diverge
/// on `(diverge_at+1)..=tip`.
fn make_divergence_chains(
    earliest: u64,
    tip: u64,
    diverge_at: u64,
) -> (HashMap<u64, BlockHash>, HashMap<u64, BlockHash>) {
    let mut local = HashMap::new();
    let mut remote = HashMap::new();
    for n in earliest..=tip {
        local.insert(n, BlockHash::from([n as u8; 32]));
        let remote_hash = if n <= diverge_at { [n as u8; 32] } else { [(n + 128) as u8; 32] };
        remote.insert(n, BlockHash::from(remote_hash));
    }
    (local, remote)
}

/// Minimal `DivergenceLookups` impl for these tests (replaces the two-closure pattern).
struct MapLookups {
    hashes: HashMap<u64, BlockHash>,
    earliest: u64,
}

impl DivergenceLookups for MapLookups {
    fn get_hash(&self, n: u64) -> StoreResult<Option<BlockHash>> {
        Ok(self.hashes.get(&n).copied())
    }
    fn get_earliest(&self) -> StoreResult<Option<(u64, BlockHash)>> {
        Ok(self.hashes.get(&self.earliest).map(|&h| (self.earliest, h)))
    }
}

/// Runs `find_divergence_point` against a mock server and asserts the expected split.
async fn assert_divergence(earliest: u64, tip: u64, diverge_at: u64, expected: u64) {
    let (local, remote) = make_divergence_chains(earliest, tip, diverge_at);
    let (handle, url) = start_mock_rpc(remote).await;
    let fetcher = TestFetcher(client_at(&url));
    let lookups = MapLookups { hashes: local, earliest };
    let result = find_divergence_point(&fetcher, &lookups, tip).await.unwrap();
    assert_eq!(result, expected);
    handle.stop().unwrap();
}

#[test]
fn test_new_validates_urls_and_counts_providers() {
    assert!(RpcClient::new(&["not a url"], &[LOCALHOST_A]).is_err());
    assert!(RpcClient::new(&[LOCALHOST_A], &["not a url"]).is_err());
    assert!(
        RpcClient::new(&[], &[LOCALHOST_A])
            .unwrap_err()
            .to_string()
            .contains("At least one data API")
    );
    assert!(
        RpcClient::new(&[LOCALHOST_A], &[])
            .unwrap_err()
            .to_string()
            .contains("At least one witness API")
    );

    for endpoints in [&[LOCALHOST_B][..], &[LOCALHOST_B, "http://localhost:8547"]] {
        assert_eq!(
            RpcClient::new(&[LOCALHOST_A], endpoints).unwrap().witness_provider_count(),
            endpoints.len()
        );
        assert_eq!(
            RpcClient::new(endpoints, &[LOCALHOST_A]).unwrap().data_provider_count(),
            endpoints.len()
        );
    }

    // The public label accessor exposes the credential-stripped `{idx}:{host}` form and
    // is total over out-of-range indices.
    let client = RpcClient::new(&[LOCALHOST_A], &[LOCALHOST_B]).unwrap();
    assert_eq!(client.witness_provider_label(0), Some("0:localhost:8546"));
    assert_eq!(client.witness_provider_label(1), None);
}

#[test]
fn test_config_propagates_to_client() {
    let make =
        |config| RpcClient::new_with_config(&[LOCALHOST_A], &[LOCALHOST_B], config, None).unwrap();
    assert!(!make(RpcClientConfig::validator()).skip_block_verification());
    assert!(make(RpcClientConfig::trace_server()).skip_block_verification());
    // `Some(0)` must not produce a permanently-blocked semaphore.
    let zero = make(RpcClientConfig {
        data_max_concurrent_requests: Some(0),
        witness_max_concurrent_requests: Some(0),
        ..Default::default()
    });
    assert_eq!(zero.data_concurrency.available_permits(), 1);
    assert_eq!(zero.witness_concurrency.available_permits(), 1);
    let client = make(RpcClientConfig {
        data_max_concurrent_requests: Some(10),
        witness_max_concurrent_requests: Some(2),
        ..Default::default()
    });
    assert_eq!(client.data_concurrency.available_permits(), 10);
    assert_eq!(client.witness_concurrency.available_permits(), 2);
}

#[tokio::test]
async fn test_find_divergence_single_block_reorg() {
    assert_divergence(1, 10, 9, 9).await;
}

#[tokio::test]
async fn test_find_divergence_multi_block_reorg() {
    assert_divergence(1, 10, 5, 5).await;
}

#[tokio::test]
async fn test_find_divergence_to_earliest() {
    assert_divergence(5, 10, 5, 5).await;
}

#[tokio::test]
async fn test_find_divergence_catastrophic_reorg() {
    let (local, remote) = make_divergence_chains(1, 5, 0); // no agreement at all
    let (handle, url) = start_mock_rpc(remote).await;
    let fetcher = TestFetcher(client_at(&url));
    let lookups = MapLookups { hashes: local, earliest: 1 };

    let result = find_divergence_point(&fetcher, &lookups, 5).await;

    assert!(result.unwrap_err().to_string().contains("Catastrophic reorg"));
    handle.stop().unwrap();
}

/// Holds references that must outlive the fetcher under test (server handle, rx).
struct FetcherHarness {
    handle: ServerHandle,
    fetcher: Arc<TestFetcher>,
    tx: kanal::Sender<()>,
    _rx: kanal::Receiver<()>,
    config: Arc<PipelineConfig>,
    shutdown: CancellationToken,
}

/// Common setup for block_fetcher tests. `config_fn` mutates the default `PipelineConfig`.
async fn fetcher_harness(
    latest: u64,
    config_fn: impl FnOnce(&mut PipelineConfig),
) -> FetcherHarness {
    let (handle, url) = start_block_number_rpc(latest).await;
    let (tx, _rx) = kanal::bounded::<()>(16);
    let mut config = PipelineConfig::default();
    config_fn(&mut config);
    FetcherHarness {
        handle,
        fetcher: fetcher_at(&url),
        tx,
        _rx,
        config: Arc::new(config),
        shutdown: CancellationToken::new(),
    }
}

#[tokio::test]
async fn test_block_fetcher_sync_target_already_reached() {
    let h = fetcher_harness(100, |c| c.sync_target = Some(5)).await;
    assert!(block_fetcher(h.fetcher, h.tx, 6, h.config, h.shutdown).await.is_ok());
    h.handle.stop().unwrap();
}

#[tokio::test]
async fn test_block_fetcher_shutdown_immediate() {
    let h = fetcher_harness(100, |_| {}).await;
    h.shutdown.cancel();
    assert!(block_fetcher(h.fetcher, h.tx, 1, h.config, h.shutdown).await.is_ok());
    h.handle.stop().unwrap();
}

#[tokio::test]
async fn test_block_fetcher_invokes_latest_block_number() {
    let h = fetcher_harness(42, |c| c.poll_interval = Duration::from_secs(60)).await;
    let canceller = h.shutdown.clone();
    tokio::spawn(async move {
        tokio::time::sleep(Duration::from_millis(200)).await;
        canceller.cancel();
    });
    assert!(block_fetcher(h.fetcher, h.tx, 100, h.config, h.shutdown).await.is_ok());
    h.handle.stop().unwrap();
}

/// Asserts that `call()` spreads load across data providers via round-robin.
///
/// Two healthy mocks, 10 calls, both must receive ≥ 3 hits (perfect distribution = 5/5).
/// Proves the counter cycles the starting provider instead of always hitting `[0]`.
#[tokio::test]
async fn test_call_round_robins_across_healthy_providers() {
    let (h1, url1, hits1) = start_counting_block_number_rpc(10, 0).await;
    let (h2, url2, hits2) = start_counting_block_number_rpc(10, 0).await;

    let client = RpcClient::new(&[url1.as_str(), url2.as_str()], &[url1.as_str()]).unwrap();
    for _ in 0..10 {
        client.get_latest_block_number().await;
    }

    let (a, b) = (hits1.load(Ordering::Relaxed), hits2.load(Ordering::Relaxed));
    assert_eq!(a + b, 10, "all calls should have succeeded");
    assert!(a >= 3 && b >= 3, "round-robin should distribute load: got {a}/{b}");

    h1.stop().unwrap();
    h2.stop().unwrap();
}

/// Asserts the round-level retry model: one failing provider + one healthy provider in
/// the same pool means the first round has 1 failure + 1 success (no sleep, no second
/// round). Total hits = 2.
#[tokio::test]
async fn test_call_falls_back_to_next_provider_same_round() {
    let config = RpcClientConfig {
        rpc_retry: BackoffPolicy::new(Duration::from_millis(1), Duration::from_millis(2)),
        ..Default::default()
    };
    // Provider A fails its single attempt (`fail_first = 1`), B serves success.
    let (ha, url_a, hits_a) = start_counting_block_number_rpc(42, 1).await;
    let (hb, url_b, hits_b) = start_counting_block_number_rpc(42, 0).await;

    let client = RpcClient::new_with_config(
        &[url_a.as_str(), url_b.as_str()],
        &[url_a.as_str()],
        config,
        None,
    )
    .unwrap();

    assert_eq!(client.get_latest_block_number().await, 42);

    let (a, b) = (hits_a.load(Ordering::Relaxed), hits_b.load(Ordering::Relaxed));
    assert_eq!(a + b, 2, "1 failed attempt on A + 1 successful attempt on B, got {a}/{b}");
    assert!(a >= 1 && b >= 1, "both providers should have been tried: got {a}/{b}");

    ha.stop().unwrap();
    hb.stop().unwrap();
}

/// A block with no transactions, so [`verify_block_integrity`] reduces to its header-hash
/// check and the fixture needs no signed transactions.
fn block_stub(header: alloy_rpc_types_eth::Header) -> Block<Transaction> {
    Block { header, ..Default::default() }
}

/// A counting `eth_getBlockByNumber` endpoint that serves `header` on every call, in
/// [`start_counting_block_number_rpc`]'s `(handle, url, hits)` shape.
async fn start_counting_block_rpc(
    header: alloy_rpc_types_eth::Header,
) -> (ServerHandle, String, Arc<AtomicUsize>) {
    let hits = Arc::new(AtomicUsize::new(0));
    let (handle, url) = serve((header, hits.clone()), |m| {
        m.register_method("eth_getBlockByNumber", |_params, (header, hits), _| {
            hits.fetch_add(1, Ordering::Relaxed);
            Ok::<_, ErrorObjectOwned>(block_stub(header.clone()))
        })
        .unwrap();
    })
    .await;
    (handle, url, hits)
}

/// Block verification is the retry loop's finalize step rather than part of the attempt
/// window (so a large block cannot read as a provider stall), and this pins the property
/// that move must not cost: an integrity failure is still that provider's error, so the
/// call rotates to the next provider instead of surfacing the bad block.
#[tokio::test]
async fn block_verification_failure_rotates_to_the_next_provider() {
    // A hash the header does not actually hash to — the first integrity check.
    let (bad_handle, bad_url, bad_hits) =
        start_counting_block_rpc(header_stub(7, BlockHash::from([9u8; 32]))).await;
    let (good_handle, good_url, good_hits) = start_counting_block_rpc(consistent_header(7)).await;

    let config = RpcClientConfig {
        rpc_retry: BackoffPolicy::new(Duration::from_millis(1), Duration::from_millis(2)),
        ..Default::default()
    };
    let client = RpcClient::new_with_config(
        &[bad_url.as_str(), good_url.as_str()],
        &[good_url.as_str()],
        config,
        None,
    )
    .unwrap();

    let block = client
        .get_block_with_deadline(BlockId::number(7), false, None)
        .await
        .expect("None deadline cannot time out");
    assert_eq!(
        block.header.hash,
        consistent_header(7).hash,
        "the verified block must come from the second provider"
    );
    assert_eq!(bad_hits.load(Ordering::Relaxed), 1, "the tampering provider must be tried");
    assert_eq!(good_hits.load(Ordering::Relaxed), 1, "rotation must reach the good provider");

    bad_handle.stop().unwrap();
    good_handle.stop().unwrap();
}

/// After every provider in a round fails, the helper sleeps and starts a new round.
/// Observable via two providers that each fail one request then recover: the call must
/// succeed after at least one full round of failures.
#[tokio::test]
async fn test_call_starts_new_round_after_all_providers_fail() {
    // Both providers fail their first request, then serve success.
    let (ha, url_a, hits_a) = start_counting_block_number_rpc(99, 1).await;
    let (hb, url_b, hits_b) = start_counting_block_number_rpc(99, 1).await;

    let config = RpcClientConfig {
        rpc_retry: BackoffPolicy::new(Duration::from_millis(1), Duration::from_millis(2)),
        ..Default::default()
    };
    let client = RpcClient::new_with_config(
        &[url_a.as_str(), url_b.as_str()],
        &[url_a.as_str()],
        config,
        None,
    )
    .unwrap();

    assert_eq!(client.get_latest_block_number().await, 99);

    // Round 1: both fail → total 2 hits, helper sleeps.
    // Round 2: first provider tried now succeeds → 1 more hit, total = 3.
    let total = hits_a.load(Ordering::Relaxed) + hits_b.load(Ordering::Relaxed);
    assert_eq!(total, 3, "round 1 fails both (2 hits), round 2 succeeds on first try (1 more)");

    ha.stop().unwrap();
    hb.stop().unwrap();
}

/// A `skip` past the configured witness endpoints is a wiring failure, and must fail this
/// one request rather than take the process down.
#[tokio::test]
async fn witness_fetch_out_of_range_returns_a_typed_error() {
    let client = RpcClient::new(&[LOCALHOST_A], &[LOCALHOST_B]).unwrap();
    let err = client
        .get_witness_light_with_deadline_from(1, 7, B256::ZERO, None)
        .await
        .expect_err("skip == provider count leaves no provider");
    assert!(
        matches!(err, WitnessFetchError::NoProviderInRange { skip: 1, configured: 1 }),
        "unexpected error: {err:?}"
    );
}

/// `get_witness` pins `rr_start = 0`, so every round visits the primary first and only
/// falls through to the backup on failure. We can't easily make the primary succeed in
/// a unit test (a valid witness payload needs real cryptographic proof material), but
/// we can still verify the ordering invariant — primary is always tried *before* the
/// backup in every round.
#[tokio::test]
async fn test_get_witness_always_starts_from_primary() {
    // Shared log records which provider was hit, in order. Both providers return a stub
    // that fails decode downstream, so every round runs to completion and all providers
    // in the pool get hit — the order is what we assert on.
    let order = Arc::new(std::sync::Mutex::new(Vec::<char>::new()));
    let (ha, url_a) = start_ordered_witness_rpc('A', order.clone()).await;
    let (hb, url_b) = start_ordered_witness_rpc('B', order.clone()).await;

    let client = RpcClient::new(&[url_a.as_str()], &[url_a.as_str(), url_b.as_str()]).unwrap();

    // Short-timeout each call so backoff doesn't stretch them into multiple rounds.
    const CALLS: usize = 5;
    for _ in 0..CALLS {
        let _ = tokio::time::timeout(
            Duration::from_millis(100),
            client.get_witness(1, BlockHash::ZERO),
        )
        .await;
    }

    let log = order.lock().unwrap();
    assert_eq!(log.len(), 2 * CALLS, "each call runs one full round hitting both: {log:?}");
    // A at every even index, B at every odd index — primary strictly precedes backup.
    for chunk in log.chunks_exact(2) {
        assert_eq!(chunk, &['A', 'B'], "primary must be hit before backup each round");
    }

    ha.stop().unwrap();
    hb.stop().unwrap();
}

/// `get_witness_light_with_deadline_from(skip=1, ..)` must never touch the first witness
/// provider: the rotation runs entirely over the remaining endpoints.
#[tokio::test]
async fn test_witness_fetch_with_skip_never_hits_skipped_provider() {
    let order = Arc::new(std::sync::Mutex::new(Vec::<char>::new()));
    let (ha, url_a) = start_ordered_witness_rpc('A', order.clone()).await;
    let (hb, url_b) = start_ordered_witness_rpc('B', order.clone()).await;

    let config = RpcClientConfig {
        rpc_retry: BackoffPolicy::new(Duration::from_millis(1), Duration::from_millis(2)),
        ..Default::default()
    };
    let client = RpcClient::new_with_config(
        &[url_a.as_str()],
        &[url_a.as_str(), url_b.as_str()],
        config,
        None,
    )
    .unwrap();

    let deadline = Instant::now() + Duration::from_millis(100);
    let result =
        client.get_witness_light_with_deadline_from(1, 1, BlockHash::ZERO, Some(deadline)).await;
    assert!(result.is_err(), "stub payloads fail decode, so the deadline must fire");

    let log = order.lock().unwrap();
    assert!(!log.is_empty(), "the non-skipped provider must have been tried");
    assert!(log.iter().all(|&l| l == 'B'), "skipped provider A must never be hit: {log:?}");

    ha.stop().unwrap();
    hb.stop().unwrap();
}

/// `get_witness_light_first_provider_only` must never rotate past the first witness
/// provider: rounds retry it alone until the caller-side timeout — the production
/// usage shape, since the method itself takes no deadline — cuts the probe off.
#[tokio::test]
async fn test_witness_fetch_first_only_never_hits_later_providers() {
    let order = Arc::new(std::sync::Mutex::new(Vec::<char>::new()));
    let (ha, url_a) = start_ordered_witness_rpc('A', order.clone()).await;
    let (hb, url_b) = start_ordered_witness_rpc('B', order.clone()).await;

    let config = RpcClientConfig {
        rpc_retry: BackoffPolicy::new(Duration::from_millis(1), Duration::from_millis(2)),
        ..Default::default()
    };
    let client = RpcClient::new_with_config(
        &[url_a.as_str()],
        &[url_a.as_str(), url_b.as_str()],
        config,
        None,
    )
    .unwrap();

    let probe = client.get_witness_light_first_provider_only(1, BlockHash::ZERO);
    let result = tokio::time::timeout(Duration::from_millis(100), probe).await;
    assert!(result.is_err(), "stub payloads fail decode, so the caller timeout must fire");

    let log = order.lock().unwrap();
    assert!(log.len() >= 2, "the first provider must be retried across rounds: {log:?}");
    assert!(log.iter().all(|&l| l == 'A'), "provider B must never be hit: {log:?}");

    ha.stop().unwrap();
    hb.stop().unwrap();
}

/// Label alignment under skip: with three witness endpoints and `skip = 1`, every
/// recorded attempt must carry its ORIGINAL-index label (`1:` / `2:`, never `0:`), and
/// the first non-skipped endpoint stays the rotation's primary. Pins the documented
/// parallel-slicing property the per-endpoint metrics rely on — a refactor that
/// re-derived labels from the sliced list would misattribute every backup attempt.
#[tokio::test]
async fn test_witness_skip_attempts_keep_original_index_labels() {
    let order = Arc::new(std::sync::Mutex::new(Vec::<char>::new()));
    let (ha, url_a) = start_ordered_witness_rpc('A', order.clone()).await;
    let (hb, url_b) = start_ordered_witness_rpc('B', order.clone()).await;
    let (hc, url_c) = start_ordered_witness_rpc('C', order.clone()).await;

    let (client, metrics) = metered_client(
        &[url_a.as_str()],
        &[url_a.as_str(), url_b.as_str(), url_c.as_str()],
        RpcClientConfig {
            rpc_retry: BackoffPolicy::new(Duration::from_millis(1), Duration::from_millis(2)),
            ..Default::default()
        },
    );

    let deadline = Instant::now() + Duration::from_millis(120);
    let result =
        client.get_witness_light_with_deadline_from(1, 1, BlockHash::ZERO, Some(deadline)).await;
    assert!(result.is_err(), "stub payloads fail decode, so the deadline must fire");

    let attempts = metrics.attempts.lock().unwrap();
    let labels: Vec<&str> = attempts
        .iter()
        .filter(|(m, _, _)| *m == RpcMethod::MegaGetBlockWitness)
        .map(|(_, label, _)| label.as_str())
        .collect();
    assert!(labels.len() >= 2, "at least one full round over both non-skipped endpoints");
    assert!(
        labels.iter().all(|l| l.starts_with("1:") || l.starts_with("2:")),
        "skipped endpoint 0 must never be attributed: {labels:?}"
    );
    assert!(labels[0].starts_with("1:"), "first non-skipped endpoint is the primary");
    assert!(
        labels.iter().any(|l| l.starts_with("2:")),
        "the failover endpoint keeps its original index label: {labels:?}"
    );

    ha.stop().unwrap();
    hb.stop().unwrap();
    hc.stop().unwrap();
}

/// Serves `mega_getBlockWitness` returning a stub that decodes-fails, while recording
/// the provider's label to a shared `order` log on each hit. Used to verify call routing.
async fn start_ordered_witness_rpc(
    label: char,
    order: Arc<std::sync::Mutex<Vec<char>>>,
) -> (ServerHandle, String) {
    let (handle, url) = serve((label, order), |m| {
        m.register_method("mega_getBlockWitness", |_p, (label, order), _| {
            order.lock().unwrap().push(*label);
            // Stub that fails base64/zstd decode, so the round continues to the next
            // provider and we see the full routing order.
            Ok::<_, ErrorObjectOwned>(format!("{WITNESS_RESPONSE_VERSION_PREFIX}AAAA"))
        })
        .unwrap();
    })
    .await;
    (handle, url)
}

/// Serves `eth_getCodeByHash` returning `codes[hash]` verbatim (so the server can return
/// bytes whose keccak256 does NOT match the requested hash, exercising the verify path).
async fn start_code_rpc(codes: HashMap<B256, Bytes>) -> (ServerHandle, String) {
    serve(codes, |m| {
        m.register_method("eth_getCodeByHash", |params, ctx, _| {
            let (hash,): (B256,) = params.parse().unwrap();
            Ok::<_, ErrorObjectOwned>(
                ctx.get(&hash).cloned().unwrap_or_else(|| Bytes::from_static(&[])),
            )
        })
        .unwrap();
    })
    .await
}

/// `get_codes(verify=true)` must abort the batch with an `Err` when the returned bytecode's
/// keccak256 doesn't match the requested hash. Documents the security contract: unverified
/// bytes never reach the cache.
#[tokio::test]
async fn test_get_codes_verify_rejects_hash_mismatch() {
    // Good entry: the "requested" hash equals keccak256 of [0x60, 0x00].
    let good_code = Bytes::from_static(&[0x60, 0x00]);
    let good_hash = Bytecode::new_raw(good_code.clone()).hash_slow();
    // Bad entry: request a hash whose keccak the server won't produce (it returns different
    // bytes). `[0xAA; 32]` is arbitrary — the server returns `[0xDE, 0xAD]` instead.
    let bad_hash = B256::from([0xAA; 32]);
    let bad_code = Bytes::from_static(&[0xDE, 0xAD]);

    let codes = HashMap::from([(good_hash, good_code.clone()), (bad_hash, bad_code)]);
    let (handle, url) = start_code_rpc(codes).await;
    let client = client_at(&url);

    // `verify=true` on just the bad hash → typed `VerificationFailure` naming that hash.
    let err = client.get_codes(&[bad_hash], true).await.expect_err("mismatch must fail");
    match err {
        CodeFetchError::VerificationFailure { requested, actual } => {
            assert_eq!(requested, bad_hash);
            assert_ne!(actual, bad_hash, "actual must reflect what the server returned");
        }
        other => panic!("expected VerificationFailure, got {other:?}"),
    }

    // Mixed batch with one bad hash → whole batch fails (security contract: discard all).
    let err = client
        .get_codes(&[good_hash, bad_hash], true)
        .await
        .expect_err("any mismatch must abort the batch");
    assert!(
        matches!(err, CodeFetchError::VerificationFailure { requested, .. } if requested == bad_hash),
        "expected VerificationFailure for bad_hash",
    );

    // `verify=false` → both entries returned (caller opted out of verification).
    let ok = client.get_codes(&[good_hash, bad_hash], false).await.unwrap();
    assert_eq!(ok.len(), 2, "verify=false must return every requested entry");
    // Compare against the canonical analyzed form (revm appends a trailing 0 byte).
    assert_eq!(ok[&good_hash].bytes_slice(), Bytecode::new_raw(good_code).bytes_slice(),);

    handle.stop().unwrap();
}

/// All-good batch: verified entries are returned as plain `Bytecode` (already internally
/// reference-counted, so `ContractCache::insert` shares the allocation without a second wrap).
#[tokio::test]
async fn test_get_codes_verify_ok_returns_bytecode() {
    let good_code = Bytes::from_static(&[0x60, 0x00, 0x60, 0x01]);
    let good_hash = Bytecode::new_raw(good_code.clone()).hash_slow();

    let (handle, url) = start_code_rpc(HashMap::from([(good_hash, good_code.clone())])).await;
    let client = client_at(&url);

    let ok = client.get_codes(&[good_hash], true).await.unwrap();
    assert_eq!(ok.len(), 1);
    let code = ok.get(&good_hash).expect("good hash present");
    assert_eq!(code.bytes_slice(), Bytecode::new_raw(good_code).bytes_slice());
    // Compile-time check that the return type is plain `Bytecode` (a cheap refcount clone).
    let _code_clone: Bytecode = code.clone();

    handle.stop().unwrap();
}

/// `eth_getCodeByHash` returning `"0x"` for a non-empty codehash (the symptom of an
/// upstream that isn't sync-ready) must be retried, not propagated as success. Without
/// the retry guard this would land in `get_codes(verify=true)` as a bytecode whose
/// keccak doesn't match the requested hash → fatal `VerificationFailure` → halt.
#[tokio::test]
async fn test_get_code_retries_empty_response_until_deadline() {
    let arbitrary_hash = B256::from([0xCC; 32]);
    // Server always returns "0x" for any hash and bumps `hits` so the test can prove
    // the call was actually retried (not accepted on first try).
    let hits = Arc::new(AtomicUsize::new(0));
    let (handle, url) = serve(hits.clone(), |m| {
        m.register_method("eth_getCodeByHash", |_p, hits, _| {
            hits.fetch_add(1, Ordering::Relaxed);
            Ok::<Bytes, ErrorObjectOwned>(Bytes::from_static(&[]))
        })
        .unwrap();
    })
    .await;

    // Tight retry config so the test wraps in well under a second.
    let config = RpcClientConfig {
        rpc_retry: BackoffPolicy::new(Duration::from_millis(5), Duration::from_millis(20)),
        per_attempt_timeout: Duration::from_millis(500),
        ..Default::default()
    };
    let client = RpcClient::new_with_config(&[&url], &[&url], config, None).unwrap();

    let deadline = Instant::now() + Duration::from_millis(300);
    let err = client
        .get_code_with_deadline(arbitrary_hash, Some(deadline))
        .await
        .expect_err("empty response with non-empty-code hash must surface as deadline");
    assert_eq!(err.method, RpcMethod::EthGetCodeByHash);
    assert!(
        hits.load(Ordering::Relaxed) > 1,
        "expected > 1 attempt before deadline (was {})",
        hits.load(Ordering::Relaxed)
    );

    handle.stop().unwrap();
}

/// The `KECCAK_EMPTY` codehash is the legitimate "empty bytecode" case: `"0x"` is the
/// correct answer and must be returned, not retried (otherwise the call would loop forever).
///
/// `client.get_code` uses `deadline = None` (unbounded retry); the outer
/// `tokio::time::timeout` is a regression guard — if the `!= KECCAK_EMPTY` check is ever
/// flipped or removed, the call would hang instead of returning, and CI would hang with
/// it. The timeout converts that failure mode into an explicit test failure.
#[tokio::test]
async fn test_get_code_accepts_empty_response_for_keccak_empty() {
    let (handle, url) = start_code_rpc(HashMap::new()).await; // server returns "0x" for everything
    let client = client_at(&url);

    let bytes = tokio::time::timeout(
        Duration::from_millis(500),
        client.get_code(revm::primitives::KECCAK_EMPTY),
    )
    .await
    .expect("KECCAK_EMPTY guard must short-circuit without retrying");
    assert!(bytes.is_empty(), "KECCAK_EMPTY hash must accept empty bytecode");

    handle.stop().unwrap();
}

/// The witness path's own semaphore feeds the same deadline-clamped acquire as the
/// data path: a witness call queued on a saturated `witness_concurrency` gives up at
/// its deadline — with the give-up and the cut-short permit-wait sample recorded —
/// instead of parking until an unrelated in-flight attempt frees a permit.
/// `test_deadline_bounds_permit_wait` pins the same clamp on the data semaphore.
#[tokio::test]
async fn test_witness_deadline_bounds_permit_wait() {
    let (client, metrics) = metered_client(
        &[LOCALHOST_A],
        &[LOCALHOST_A],
        RpcClientConfig { witness_max_concurrent_requests: Some(1), ..Default::default() },
    );
    // Hold the single witness permit for the whole test: the call stays queued and
    // nothing is ever dialed.
    let _held = client.witness_concurrency.acquire().await.unwrap();

    let err = tokio::time::timeout(
        Duration::from_secs(5),
        client.get_witness_light_with_deadline(
            2,
            B256::ZERO,
            Some(Instant::now() + Duration::from_millis(20)),
        ),
    )
    .await
    .expect("call must give up at its deadline instead of hanging")
    .expect_err("no permit ever frees, so the call must exceed its deadline");
    assert_eq!(err.method, RpcMethod::MegaGetBlockWitness);

    assert_eq!(
        *metrics.deadlines.lock().unwrap(),
        vec![RpcMethod::MegaGetBlockWitness],
        "exactly one give-up per logical call",
    );
    assert_eq!(
        *metrics.permit_waits.lock().unwrap(),
        vec![RpcMethod::MegaGetBlockWitness],
        "the cut-short wait still records a permit-wait sample",
    );
    assert!(
        metrics.attempts.lock().unwrap().is_empty(),
        "no attempt ran — the whole budget died in the permit queue",
    );
}

/// A long permit wait must not defeat the rotation reserve: `ReserveHalf` recomputes
/// its halving after the permit is acquired, so a call that spent most of its budget
/// queued still splits what is left across providers. Goes red with the cap frozen at
/// chain entry — post-queue `min(entry_cap, remaining)` hands the stalled primary
/// everything that is left and the fallback is never tried.
#[tokio::test]
async fn test_reserve_half_recomputes_after_permit_wait() {
    // Primary stalls (accepts, never answers); the fallback answers junk fast — any
    // completed round trip against it proves the rotation reached it.
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let url_a = format!("http://{}/", listener.local_addr().unwrap());
    let _held_open = listener;
    let order = Arc::new(std::sync::Mutex::new(Vec::<char>::new()));
    let (hb, url_b) = start_ordered_witness_rpc('B', order).await;

    let (client, metrics) = metered_client(
        &[url_b.as_str()],
        &[url_a.as_str(), url_b.as_str()],
        RpcClientConfig {
            witness_max_concurrent_requests: Some(1),
            witness_per_attempt_timeout: Some(Duration::from_millis(300)),
            rpc_retry: BackoffPolicy::new(Duration::from_millis(1), Duration::from_millis(2)),
            ..Default::default()
        },
    );

    // Hold the only witness permit for 500ms of the call's 800ms budget.
    let permit = Arc::clone(&client.witness_concurrency).acquire_owned().await.unwrap();
    tokio::spawn(async move {
        tokio::time::sleep(Duration::from_millis(500)).await;
        drop(permit);
    });

    let deadline = Instant::now() + Duration::from_millis(800);
    let _ = tokio::time::timeout(
        Duration::from_secs(5),
        client.get_witness_light_with_deadline(1, B256::ZERO, Some(deadline)),
    )
    .await
    .expect("call must give up by its deadline");

    let attempts = metrics.attempts.lock().unwrap();
    let providers: std::collections::HashSet<&str> =
        attempts.iter().map(|(_, p, _)| p.as_str()).collect();
    assert!(
        providers.len() >= 2,
        "post-queue halving must leave the fallback a window: {attempts:?}",
    );
    hb.stop().unwrap();
}

/// A provider that accepts the TCP connection but never replies must be detected by the
/// per-attempt timeout — even when the call has no deadline (the chain-sync contract).
/// Without per-attempt timing, the retry loop wedges on the stalled provider forever.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn test_per_attempt_timeout_rotates_past_stalled_provider() {
    // Stalled "provider": bind a TCP listener that accepts connections but never reads
    // or writes. A client request to it will hang on the response.
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let stalled_addr = listener.local_addr().unwrap();
    let stalled_url = format!("http://{stalled_addr}/");
    // Keep the listener alive (in scope) so the OS doesn't refuse the connection — we
    // want accept + never-reply, not refused. Drops cleanly at end of test.
    let _listener = listener;

    // Healthy provider as the second endpoint. Round-robin starts at index 0 so the
    // call hits the stalled provider first, has to time out the attempt, then rotates.
    let healthy_latest = 4242u64;
    let (handle, healthy_url) = start_block_number_rpc(healthy_latest).await;

    let config = RpcClientConfig {
        rpc_retry: BackoffPolicy::new(Duration::from_millis(5), Duration::from_millis(20)),
        // Short per-attempt so a stalled provider rotates quickly.
        per_attempt_timeout: Duration::from_millis(150),
        ..Default::default()
    };
    let client =
        RpcClient::new_with_config(&[&stalled_url, &healthy_url], &[&healthy_url], config, None)
            .unwrap();

    // Bound the test wall clock with `tokio::time::timeout` (NOT a deadline parameter):
    // this tests the `deadline = None` path. If the bug regressed, the call would hang
    // and this outer timeout would fire instead of the call returning Ok.
    let result = tokio::time::timeout(Duration::from_secs(3), client.get_latest_block_number())
        .await
        .expect("call must return — per-attempt timeout should rotate past stalled provider");
    assert_eq!(result, healthy_latest);

    handle.stop().unwrap();
}

/// An endpoint whose TCP handshake gets no answer (a dead host, or a firewall silently
/// dropping SYNs) must fail within `connect_timeout` and rotate, not burn the entire
/// `per_attempt_timeout` on every attempt. Simulated with a backlog-1 listener whose
/// accept queue is pre-filled: further handshakes are dropped at the connect phase.
/// (A closed port answers with RST and fails instantly — that case needs no bound.)
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn test_connect_timeout_rotates_past_unreachable_provider() {
    let sock = tokio::net::TcpSocket::new_v4().unwrap();
    sock.bind("127.0.0.1:0".parse().unwrap()).unwrap();
    let listener = sock.listen(1).unwrap();
    let unreachable_addr = listener.local_addr().unwrap();
    let unreachable_url = format!("http://{unreachable_addr}/");
    // Keep the listener alive (in scope) without ever accepting, so parked handshakes
    // stay queued for the whole test.
    let _listener = listener;

    // Saturate the accept queue: connect until handshakes stop completing. Established
    // streams are parked in `queue_filler` to keep their slots occupied; the first
    // connect that hangs proves further handshakes get no reply.
    let mut queue_filler = Vec::new();
    loop {
        match tokio::time::timeout(
            Duration::from_millis(250),
            tokio::net::TcpStream::connect(unreachable_addr),
        )
        .await
        {
            Ok(Ok(stream)) => queue_filler.push(stream),
            _ => break,
        }
        if queue_filler.len() >= 64 {
            // The kernel keeps completing handshakes far past the requested backlog, so
            // the no-reply condition cannot be reproduced on this host. On Linux — the
            // CI platform, where a backlog-1 listener saturates within a few connects —
            // that is a hard failure: this is the only regression test of
            // `connect_timeout`, and a silent skip would let a regression ship behind a
            // green check. Other dev platforms keep the loud skip.
            if cfg!(target_os = "linux") {
                panic!(
                    "accept queue did not saturate after 64 connects — \
                     the connect-timeout path was never exercised"
                );
            }
            eprintln!("skipping: accept queue did not saturate");
            return;
        }
    }

    // Healthy provider as the second endpoint. Round-robin starts at index 0 so the
    // call hits the unreachable provider first, has to time out the connect, then
    // rotates.
    let healthy_latest = 7777u64;
    let (handle, healthy_url) = start_block_number_rpc(healthy_latest).await;

    let config = RpcClientConfig {
        rpc_retry: BackoffPolicy::new(Duration::from_millis(5), Duration::from_millis(20)),
        connect_timeout: Duration::from_millis(200),
        // Deliberately enormous: if the connect phase were bounded only by the attempt
        // budget, the outer timeout below would fire long before this elapses.
        per_attempt_timeout: Duration::from_secs(60),
        ..Default::default()
    };
    let client = RpcClient::new_with_config(
        &[&unreachable_url, &healthy_url],
        &[&healthy_url],
        config,
        None,
    )
    .unwrap();

    let result = tokio::time::timeout(Duration::from_secs(5), client.get_latest_block_number())
        .await
        .expect("connect timeout must rotate past the unreachable provider");
    assert_eq!(result, healthy_latest);

    handle.stop().unwrap();
}

/// Reporting uses a dedicated provider and does not go through the retry helper, but it
/// still must have per-attempt timeout protection so the validation reporter task cannot
/// wedge forever on a TCP-accept-no-reply endpoint.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn test_set_validated_chain_times_out_stalled_report_provider() {
    // Stalled report endpoint: keep a listener open so TCP connects succeed, but never
    // accept/read/write from it. The HTTP request then waits forever without the timeout.
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let stalled_report_url = format!("http://{}/", listener.local_addr().unwrap());
    let _listener = listener;

    // Data/witness endpoints are unused by `set_validated_chain`, but the client
    // constructor requires them to be configured.
    let (handle, data_url) = start_block_number_rpc(1).await;

    let config =
        RpcClientConfig { per_attempt_timeout: Duration::from_millis(150), ..Default::default() };
    let client =
        RpcClient::new_with_config(&[&data_url], &[&data_url], config, Some(&stalled_report_url))
            .unwrap();

    let err = tokio::time::timeout(
        Duration::from_secs(3),
        client.set_validated_chain(BlockRef::new(1, B256::ZERO), BlockRef::new(2, B256::ZERO)),
    )
    .await
    .expect("report call must return after per-attempt timeout")
    .expect_err("stalled report endpoint should time out");
    assert!(
        err.to_string().contains("mega_setValidatedChain timed out"),
        "unexpected error: {err}"
    );

    handle.stop().unwrap();
}

/// `mega_setValidatedChain` takes two positional `{ blockNumber, blockHash }` objects with the
/// number as a hex quantity — the receiver's `BlockRef` — and its reply carries either end as
/// such an object or `null`.
#[tokio::test]
async fn set_validated_chain_speaks_the_receivers_wire_shape() {
    let (data, data_url) = start_block_number_rpc(1).await;
    let received = Arc::new(std::sync::Mutex::new(None));
    let (report, report_url) = serve(Arc::clone(&received), |m| {
        m.register_method("mega_setValidatedChain", |params, received, _| {
            let raw: serde_json::Value = params.parse().unwrap();
            *received.lock().unwrap() = Some(raw);
            Ok::<_, ErrorObjectOwned>(serde_json::json!({
                "accepted": false,
                "anchor": { "blockNumber": "0x5", "blockHash": B256::repeat_byte(5) },
                "validated": null,
            }))
        })
        .unwrap();
    })
    .await;
    let client = RpcClient::new_with_config(
        &[&data_url],
        &[&data_url],
        RpcClientConfig::default(),
        Some(&report_url),
    )
    .unwrap();

    let response = client
        .set_validated_chain(
            BlockRef::new(10, B256::repeat_byte(0xa)),
            BlockRef::new(26, B256::repeat_byte(0xb)),
        )
        .await
        .unwrap();

    assert_eq!(
        received.lock().unwrap().take().unwrap(),
        serde_json::json!([
            { "blockNumber": "0xa", "blockHash": B256::repeat_byte(0xa) },
            { "blockNumber": "0x1a", "blockHash": B256::repeat_byte(0xb) },
        ])
    );
    assert_eq!(
        response,
        SetValidatedChainResponse {
            accepted: false,
            anchor: Some(BlockRef::new(5, B256::repeat_byte(5))),
            validated: None,
        }
    );

    report.stop().unwrap();
    data.stop().unwrap();
}

/// `find_header` / `find_header_with_deadline` return `None` without retrying on a `null` answer
/// (by hash and by number), retry transient RPC errors, and respect the caller's deadline.
#[tokio::test]
async fn find_header_reports_an_unknown_block_as_none() {
    let known = consistent_header(7);
    let unknown = B256::repeat_byte(0xee);
    let err_hash = B256::repeat_byte(0xbb);
    let (null_hits, err_hits) = (Arc::new(AtomicUsize::new(0)), Arc::new(AtomicUsize::new(0)));
    let (handle, url) =
        serve((known.clone(), Arc::clone(&null_hits), Arc::clone(&err_hits)), |m| {
            m.register_method("eth_getHeaderByHash", move |params, (known, nulls, errs), _| {
                let (hash,): (B256,) = params.parse().unwrap();
                if hash == known.hash {
                    Ok::<Option<Header>, ErrorObjectOwned>(Some(known.clone()))
                } else if hash == err_hash {
                    errs.fetch_add(1, Ordering::Relaxed);
                    Err(ErrorObjectOwned::owned(-32000, "transient error", None::<()>))
                } else {
                    nulls.fetch_add(1, Ordering::Relaxed);
                    Ok(None)
                }
            })
            .unwrap();
            m.register_method("eth_getHeaderByNumber", |params, (known, _, _), _| {
                let (hex,): (String,) = params.parse().unwrap();
                Ok::<_, ErrorObjectOwned>((parse_hex_u64(&hex) == 7).then(|| known.clone()))
            })
            .unwrap();
        })
        .await;
    let cfg = RpcClientConfig {
        rpc_retry: BackoffPolicy::new(Duration::from_millis(2), Duration::from_millis(5)),
        per_attempt_timeout: Duration::from_millis(100),
        ..RpcClientConfig::trace_server()
    };
    let client = RpcClient::new_with_config(&[&url], &[&url], cfg, None).unwrap();

    let by_hash = |h: B256| client.find_header(BlockId::Hash(h.into()), true);
    let by_num = |n: u64| client.find_header(BlockId::Number(n.into()), false);
    let found = tokio::time::timeout(Duration::from_secs(5), async {
        (by_hash(known.hash).await, by_hash(unknown).await, by_num(7).await, by_num(8).await)
    })
    .await
    .expect("a null answer must not be retried");
    assert_eq!(found.0.map(|h| h.hash), Some(known.hash));
    assert!(found.1.is_none() && found.3.is_none());
    assert_eq!(found.2.map(|h| h.hash), Some(known.hash));

    // Deadline-aware: `null` fast-fails in 1 call; RPC errors retry until the deadline expires.
    null_hits.store(0, Ordering::Relaxed);
    let start = Instant::now();
    let res = client
        .find_header_with_deadline(unknown.into(), true, Some(start + Duration::from_secs(5)))
        .await;
    assert!(matches!(res, Ok(None)) && null_hits.load(Ordering::Relaxed) == 1);
    assert!(start.elapsed() < Duration::from_secs(1), "null header must fast-fail");

    let err = client
        .find_header_with_deadline(
            err_hash.into(),
            true,
            Some(Instant::now() + Duration::from_millis(300)),
        )
        .await
        .expect_err("transient RPC error must time out at deadline");
    assert_eq!(err.method, RpcMethod::EthGetHeader);
    assert!(err_hits.load(Ordering::Relaxed) >= 2, "errors must retry before deadline");
    handle.stop().unwrap();
}

/// Mock `eth_getHeaderByHash` endpoint: fails the first `fail_first` requests with a synthetic
/// RPC error, then returns `response` (`Some(header)` or `None`).
async fn start_header_by_hash_rpc(
    response: Option<Header>,
    fail_first: usize,
) -> (ServerHandle, String, Arc<AtomicUsize>) {
    let hits = Arc::new(AtomicUsize::new(0));
    let (handle, url) = serve((response, fail_first, Arc::clone(&hits)), |m| {
        m.register_method("eth_getHeaderByHash", |_params, (resp, fail_first, hits), _| {
            if hits.fetch_add(1, Ordering::Relaxed) < *fail_first {
                Err::<Option<Header>, _>(err_obj("synthetic header error"))
            } else {
                Ok(resp.clone())
            }
        })
        .unwrap();
    })
    .await;
    (handle, url, hits)
}

/// Multi-provider `[lagging_null, synced_header]`: `find_header_with_deadline` finds the header
/// regardless of which round-robin slot starts the probe, with zero backoff sleep on `null`.
#[tokio::test]
async fn find_header_probes_remaining_providers_on_lagging_null() {
    let known = consistent_header(42);
    let (h_lag, url_lag, lag_hits) = start_header_by_hash_rpc(None, 0).await;
    let (h_sync, url_sync, sync_hits) = start_header_by_hash_rpc(Some(known.clone()), 0).await;

    // Enormous backoff so any accidental sleep on `null` blows the 1s elapsed assertion.
    let (client, metrics) = metered_client(
        &[url_lag.as_str(), url_sync.as_str()],
        &[url_sync.as_str()],
        RpcClientConfig {
            rpc_retry: BackoffPolicy::new(Duration::from_secs(10), Duration::from_secs(10)),
            ..RpcClientConfig::trace_server()
        },
    );

    // Call 1 starts at slot 0 (`lagging_null`): probes slot 0 (`null`), immediately rotates
    // to slot 1 (`synced_header`) with zero backoff, and returns the verified header.
    let start = Instant::now();
    let header = client
        .find_header_with_deadline(known.hash.into(), true, Some(start + Duration::from_secs(5)))
        .await
        .expect("must not time out")
        .expect("synced provider must supply the header");
    assert_eq!(header.hash, known.hash);
    assert!(start.elapsed() < Duration::from_secs(1), "null probe must not sleep");
    assert_eq!(
        (lag_hits.load(Ordering::Relaxed), sync_hits.load(Ordering::Relaxed)),
        (1, 1),
        "slot 0 must rotate to slot 1 on null",
    );
    assert!(metrics.retries.lock().unwrap().is_empty(), "null must not count as a retry");

    // Call 2 starts at slot 1 (`synced_header`): succeeds immediately without touching slot 0.
    let start = Instant::now();
    let header = client
        .find_header_with_deadline(known.hash.into(), true, Some(start + Duration::from_secs(5)))
        .await
        .expect("must not time out")
        .expect("synced provider at slot 1 must succeed directly");
    assert_eq!(header.hash, known.hash);
    assert!(start.elapsed() < Duration::from_secs(1));
    assert_eq!(
        (lag_hits.load(Ordering::Relaxed), sync_hits.load(Ordering::Relaxed)),
        (1, 2),
        "slot 1 hit must not touch lagging slot 0",
    );

    h_lag.stop().unwrap();
    h_sync.stop().unwrap();
}

/// When all `N` configured data providers answer `null`, `find_header_with_deadline` probes each
/// provider once (exact `N` calls, zero backoff sleep) and returns `Ok(None)`.
#[tokio::test]
async fn find_header_all_null_probes_each_provider_once_without_backoff() {
    let unknown = B256::repeat_byte(0xaa);
    let (h0, url0, hits0) = start_header_by_hash_rpc(None, 0).await;
    let (h1, url1, hits1) = start_header_by_hash_rpc(None, 0).await;
    let (h2, url2, hits2) = start_header_by_hash_rpc(None, 0).await;

    let (client, metrics) = metered_client(
        &[url0.as_str(), url1.as_str(), url2.as_str()],
        &[url0.as_str()],
        RpcClientConfig {
            rpc_retry: BackoffPolicy::new(Duration::from_secs(10), Duration::from_secs(10)),
            ..RpcClientConfig::trace_server()
        },
    );

    // Call 1 (starts at slot 0) and Call 2 (starts at slot 1) each visit every provider once.
    for expected_each in [1usize, 2usize] {
        let start = Instant::now();
        let res = client
            .find_header_with_deadline(unknown.into(), true, Some(start + Duration::from_secs(5)))
            .await
            .expect("all-null must not time out");
        assert!(res.is_none(), "all-null must conclude Ok(None)");
        assert!(start.elapsed() < Duration::from_secs(1), "all-null must not backoff-sleep");
        assert_eq!(
            [
                hits0.load(Ordering::Relaxed),
                hits1.load(Ordering::Relaxed),
                hits2.load(Ordering::Relaxed),
            ],
            [expected_each; 3],
            "each of the 3 providers must be probed exactly once per call",
        );
    }

    assert!(metrics.retries.lock().unwrap().is_empty(), "all-null must record zero retries");
    assert!(metrics.deadlines.lock().unwrap().is_empty(), "all-null must record zero deadlines");
    let attempts = metrics.attempts.lock().unwrap();
    assert_eq!(attempts.len(), 6);
    assert!(
        attempts.iter().all(|(m, _, o)| *m == RpcMethod::EthGetHeader && o.is_success()),
        "each null answer must record Success: {attempts:?}",
    );

    h0.stop().unwrap();
    h1.stop().unwrap();
    h2.stop().unwrap();
}

/// Mixed `null` + transient error invariants:
/// 1. `[lagging_null, transient_err -> synced_header]` (and the reversed starting order
///    `[transient_err -> synced_header, lagging_null]`) retries the failing provider and recovers
///    `Ok(Some(header))`, probing the `null` provider at most once.
/// 2. `[lagging_null, transient_err -> null]` concludes `Ok(None)` only after the failing provider
///    recovers and also answers `null` (probing the already-`null` provider only once).
/// 3. `[lagging_null, persistent_err]` returns `Err(RpcDeadlineExceeded)` when `deadline` fires
///    instead of misclassifying the transient error as an authoritative `Ok(None)`.
#[tokio::test]
async fn find_header_retries_transient_error_despite_other_provider_null() {
    let known = consistent_header(99);
    let fast_retry = || RpcClientConfig {
        rpc_retry: BackoffPolicy::new(Duration::from_millis(5), Duration::from_millis(10)),
        ..RpcClientConfig::trace_server()
    };

    // 1a. Starts at lagging_null (slot 0), then transient_err -> synced_header (slot 1).
    let (h_lag, url_lag, lag_hits) = start_header_by_hash_rpc(None, 0).await;
    let (h_flaky, url_flaky, flaky_hits) = start_header_by_hash_rpc(Some(known.clone()), 1).await;
    let client = RpcClient::new_with_config(
        &[url_lag.as_str(), url_flaky.as_str()],
        &[url_flaky.as_str()],
        fast_retry(),
        None,
    )
    .unwrap();
    let header = client
        .find_header_with_deadline(
            known.hash.into(),
            true,
            Some(Instant::now() + Duration::from_secs(5)),
        )
        .await
        .expect("must recover after transient error")
        .expect("must return synced header, not false None");
    assert_eq!(header.hash, known.hash);
    assert_eq!(lag_hits.load(Ordering::Relaxed), 1, "null provider probed at most once");
    assert_eq!(flaky_hits.load(Ordering::Relaxed), 2, "failing provider retried until recovery");
    h_lag.stop().unwrap();
    h_flaky.stop().unwrap();

    // 1b. Starts at transient_err -> synced_header (slot 0), then lagging_null (slot 1).
    let (h_flaky, url_flaky, flaky_hits) = start_header_by_hash_rpc(Some(known.clone()), 1).await;
    let (h_lag, url_lag, lag_hits) = start_header_by_hash_rpc(None, 0).await;
    let client = RpcClient::new_with_config(
        &[url_flaky.as_str(), url_lag.as_str()],
        &[url_flaky.as_str()],
        fast_retry(),
        None,
    )
    .unwrap();
    let header = client
        .find_header_with_deadline(
            known.hash.into(),
            true,
            Some(Instant::now() + Duration::from_secs(5)),
        )
        .await
        .expect("must recover after transient error")
        .expect("must return synced header, not false None");
    assert_eq!(header.hash, known.hash);
    assert_eq!(flaky_hits.load(Ordering::Relaxed), 2);
    assert_eq!(lag_hits.load(Ordering::Relaxed), 1);
    h_flaky.stop().unwrap();
    h_lag.stop().unwrap();

    // 2. `[lagging_null, transient_err -> null]` settles to `Ok(None)` once both answer `null`.
    let (h_lag, url_lag, lag_hits) = start_header_by_hash_rpc(None, 0).await;
    let (h_flaky_null, url_flaky_null, flaky_null_hits) = start_header_by_hash_rpc(None, 1).await;
    let client = RpcClient::new_with_config(
        &[url_lag.as_str(), url_flaky_null.as_str()],
        &[url_lag.as_str()],
        fast_retry(),
        None,
    )
    .unwrap();
    let res = client
        .find_header_with_deadline(
            B256::repeat_byte(0xcc).into(),
            true,
            Some(Instant::now() + Duration::from_secs(5)),
        )
        .await
        .expect("must settle once failing provider recovers with null");
    assert!(res.is_none());
    assert_eq!(lag_hits.load(Ordering::Relaxed), 1, "already-null provider is skipped on retry");
    assert_eq!(flaky_null_hits.load(Ordering::Relaxed), 2);
    h_lag.stop().unwrap();
    h_flaky_null.stop().unwrap();

    // 3. `[lagging_null, persistent_err]` must time out with RpcDeadlineExceeded, never Ok(None).
    let (h_lag, url_lag, lag_hits) = start_header_by_hash_rpc(None, 0).await;
    let (h_err, url_err, err_hits) = start_header_by_hash_rpc(None, usize::MAX).await;
    let client = RpcClient::new_with_config(
        &[url_lag.as_str(), url_err.as_str()],
        &[url_lag.as_str()],
        fast_retry(),
        None,
    )
    .unwrap();
    let err = client
        .find_header_with_deadline(
            known.hash.into(),
            true,
            Some(Instant::now() + Duration::from_millis(250)),
        )
        .await
        .expect_err("persistent error on one provider must not conclude Ok(None)");
    assert_eq!(err.method, RpcMethod::EthGetHeader);
    assert_eq!(lag_hits.load(Ordering::Relaxed), 1, "null provider must not be spammed on retries");
    assert!(err_hits.load(Ordering::Relaxed) >= 2, "erroring provider must retry until deadline");
    h_lag.stop().unwrap();
    h_err.stop().unwrap();
}

#[test]
fn test_endpoint_label_extracts_host_without_credentials() {
    assert_eq!(
        &*endpoint_label("http://witness.example.com:8545/rpc", 0),
        "0:witness.example.com:8545"
    );
    assert_eq!(&*endpoint_label("http://127.0.0.1:9000", 1), "1:127.0.0.1:9000");
    // userinfo, path, and query are all stripped — no credential can reach a label/log.
    assert_eq!(&*endpoint_label("https://user:secret@host.io/v1?token=abc", 2), "2:host.io");
    // No host to extract → stable positional fallback.
    assert_eq!(&*endpoint_label("", 3), "provider_3");
    // Same authority, different index → distinct labels, so per-endpoint metrics don't merge.
    assert_ne!(
        endpoint_label("https://gw.saas.io/key-a", 0),
        endpoint_label("https://gw.saas.io/key-b", 1)
    );
}

/// Captures [`RpcMetrics`] callbacks so tests can assert per-endpoint attribution.
#[derive(Default)]
struct CapturingMetrics {
    attempts: std::sync::Mutex<Vec<(RpcMethod, String, RpcAttemptOutcome)>>,
    retries: std::sync::Mutex<Vec<RpcMethod>>,
    deadlines: std::sync::Mutex<Vec<RpcMethod>>,
    permit_waits: std::sync::Mutex<Vec<RpcMethod>>,
}

impl RpcMetrics for CapturingMetrics {
    fn on_rpc_attempt(
        &self,
        method: RpcMethod,
        provider: &str,
        outcome: RpcAttemptOutcome,
        _duration_secs: f64,
    ) {
        self.attempts.lock().unwrap().push((method, provider.to_owned(), outcome));
    }

    fn on_rpc_retry(&self, method: RpcMethod) {
        self.retries.lock().unwrap().push(method);
    }

    fn on_rpc_permit_wait(&self, method: RpcMethod, _wait_secs: f64) {
        self.permit_waits.lock().unwrap().push(method);
    }

    fn on_rpc_deadline_exceeded(&self, method: RpcMethod, _elapsed_secs: f64) {
        self.deadlines.lock().unwrap().push(method);
    }

    fn on_witness_fetch(&self, _breakdown: WitnessSizeBreakdown) {}
}

/// Builds an [`RpcClient`] wired to a fresh [`CapturingMetrics`] — the shared scaffolding
/// of the metrics-attribution tests.
fn metered_client(
    data: &[&str],
    witness: &[&str],
    config: RpcClientConfig,
) -> (RpcClient, Arc<CapturingMetrics>) {
    let metrics = Arc::new(CapturingMetrics::default());
    let client =
        RpcClient::new_with_config(data, witness, config.with_metrics(metrics.clone()), None)
            .unwrap();
    (client, metrics)
}

/// Calls `get_latest_block_number` with `budget` and asserts the typed give-up plus exactly
/// one recorded deadline; the outer timeout turns a hung give-up into a clean failure.
async fn expect_deadline_give_up(client: &RpcClient, metrics: &CapturingMetrics, budget: Duration) {
    let err = tokio::time::timeout(
        Duration::from_secs(5),
        client.get_latest_block_number_with_deadline(Some(Instant::now() + budget)),
    )
    .await
    .expect("call must give up at its deadline instead of hanging")
    .expect_err("call must exceed its deadline");
    assert_eq!(err.method, RpcMethod::EthBlockNumber);
    assert_eq!(
        *metrics.deadlines.lock().unwrap(),
        vec![RpcMethod::EthBlockNumber],
        "exactly one give-up per logical call",
    );
}

/// Each provider attempt reports its own endpoint label and outcome: a failing primary
/// records `Error` against its host, the healthy backup records `Success` against its host.
/// This is the per-endpoint attribution the collapsed method-only metric could not give.
#[tokio::test]
async fn test_metrics_record_per_provider_attempt_outcomes() {
    let (ha, url_a, _) = start_counting_block_number_rpc(7, usize::MAX).await; // always errors
    let (hb, url_b) = start_block_number_rpc(7).await;

    // Data round-robin starts at index 0, so the failing A is tried before the healthy B.
    let (client, metrics) = metered_client(
        &[url_a.as_str(), url_b.as_str()],
        &[url_a.as_str()],
        RpcClientConfig {
            rpc_retry: BackoffPolicy::new(Duration::from_millis(1), Duration::from_millis(2)),
            ..Default::default()
        },
    );

    assert_eq!(client.get_latest_block_number().await, 7);

    let attempts = metrics.attempts.lock().unwrap();
    assert_eq!(
        *attempts,
        vec![
            (
                RpcMethod::EthBlockNumber,
                endpoint_label(&url_a, 0).to_string(),
                RpcAttemptOutcome::Error
            ),
            (
                RpcMethod::EthBlockNumber,
                endpoint_label(&url_b, 1).to_string(),
                RpcAttemptOutcome::Success
            ),
        ],
        "expected A→Error then B→Success, each tagged with its own endpoint host",
    );

    ha.stop().unwrap();
    hb.stop().unwrap();
}

/// A logical call that exhausts its deadline records exactly one `on_rpc_deadline_exceeded`
/// (the operator-facing "request timed out" signal), on top of the per-attempt failures.
#[tokio::test]
async fn test_metrics_record_deadline_exceeded_once() {
    let (h, url, _) = start_counting_block_number_rpc(1, usize::MAX).await; // always errors

    let (client, metrics) = metered_client(
        &[url.as_str()],
        &[url.as_str()],
        RpcClientConfig {
            rpc_retry: BackoffPolicy::new(Duration::from_millis(5), Duration::from_millis(10)),
            ..Default::default()
        },
    );

    expect_deadline_give_up(&client, &metrics, Duration::from_millis(150)).await;
    // Not asserted as all-`Error`: near the deadline a laggy response can legitimately be
    // clamped into `Timeout`/`DeadlineClamped` (exact attribution is pinned by
    // `test_metrics_record_per_provider_attempt_outcomes`).
    let attempts = metrics.attempts.lock().unwrap();
    assert!(
        !attempts.is_empty() && attempts.iter().all(|(_, _, o)| *o != RpcAttemptOutcome::Success),
        "every recorded attempt failed before the give-up: {attempts:?}",
    );

    h.stop().unwrap();
}

/// A call whose whole budget dies queued for a concurrency permit gives up at its deadline
/// instead of blocking until an unrelated permit frees, and still records the give-up plus
/// the cut-short permit-wait sample.
#[tokio::test]
async fn test_deadline_bounds_permit_wait() {
    let (client, metrics) = metered_client(
        &[LOCALHOST_A],
        &[LOCALHOST_A],
        RpcClientConfig { data_max_concurrent_requests: Some(1), ..Default::default() },
    );

    // Hold the single data permit for the whole test: the call stays queued and nothing
    // is ever dialed.
    let _held = client.data_concurrency.acquire().await.unwrap();

    expect_deadline_give_up(&client, &metrics, Duration::from_millis(20)).await;
    assert_eq!(
        *metrics.permit_waits.lock().unwrap(),
        vec![RpcMethod::EthBlockNumber],
        "the cut-short wait still records a permit-wait sample",
    );
    assert!(
        metrics.attempts.lock().unwrap().is_empty(),
        "no attempt ran — the whole budget died in the permit queue",
    );
}

/// A finalize that outruns the caller's deadline is abandoned and books as
/// `deadline_clamped` — the attempt window must not be re-entered and the loop must
/// not hang on the finish future. Drives `round_robin_with_backoff` directly with an
/// instant transport and a never-finishing finalize, the seam the fixed witness
/// decoders leave uninjectable. Goes red if the finalize await loses its deadline
/// bound (the call hangs to the outer 5s guard) or lands on the wrong outcome.
#[tokio::test]
async fn test_finalize_outrun_books_as_deadline_clamped() {
    let provider: RootProvider<Optimism> =
        alloy_provider::ProviderBuilder::default().connect_http(LOCALHOST_A.parse().unwrap());
    let labels = [endpoint_label(LOCALHOST_A, 0)];
    let semaphore = Semaphore::new(1);
    let policy = BackoffPolicy::new(Duration::from_millis(1), Duration::from_millis(2));
    let metrics = Arc::new(CapturingMetrics::default());
    let metrics_dyn: Arc<dyn RpcMetrics> = metrics.clone();

    let started = Instant::now();
    let result = tokio::time::timeout(
        Duration::from_secs(5),
        round_robin_with_backoff(
            std::slice::from_ref(&provider),
            &labels,
            &semaphore,
            &policy,
            AttemptCap::ReserveHalf { ceiling: Duration::from_secs(10) },
            0,
            RpcMethod::EthBlockNumber,
            Some(&metrics_dyn),
            Some(Instant::now() + Duration::from_millis(50)),
            false,
            |_provider, _label| Box::pin(async { Ok(()) }),
            |(), _label| {
                Box::pin(async {
                    tokio::time::sleep(Duration::from_secs(30)).await;
                    Ok(())
                })
            },
        ),
    )
    .await
    .expect("the finalize must be cut at the deadline, not awaited to completion")
    .expect_err("an outrun finalize must surface the deadline give-up");
    assert_eq!(result.method, RpcMethod::EthBlockNumber);
    assert!(started.elapsed() < Duration::from_secs(2), "gave up late: {:?}", started.elapsed());

    assert_eq!(
        *metrics.attempts.lock().unwrap(),
        vec![(
            RpcMethod::EthBlockNumber,
            endpoint_label(LOCALHOST_A, 0).to_string(),
            RpcAttemptOutcome::DeadlineClamped,
        )],
        "the transport succeeded and the finalize ate the budget — deadline pressure, \
         not a provider stall",
    );
    assert_eq!(*metrics.deadlines.lock().unwrap(), vec![RpcMethod::EthBlockNumber]);
}

/// A best-effort caller's deadline give-up must not log the operator-paging WARN.
/// The normal path first proves the capture works (same `log_at!` expansion, so the
/// same `warn!` callsite the absence assertion depends on), then the best-effort path
/// must leave the WARN buffer empty — its give-up logs at debug. Uses the held-permit
/// give-up, so no endpoint is ever contacted and both give-ups are deterministic.
#[tokio::test]
async fn test_best_effort_give_up_logs_quietly() {
    #[derive(Clone)]
    struct SharedBuf(Arc<std::sync::Mutex<Vec<u8>>>);
    impl std::io::Write for SharedBuf {
        fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
            self.0.lock().unwrap().extend_from_slice(bytes);
            Ok(bytes.len())
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }
    impl<'a> tracing_subscriber::fmt::MakeWriter<'a> for SharedBuf {
        type Writer = SharedBuf;
        fn make_writer(&'a self) -> Self::Writer {
            self.clone()
        }
    }

    let buf = Arc::new(std::sync::Mutex::new(Vec::<u8>::new()));
    let subscriber = tracing_subscriber::fmt()
        .with_writer(SharedBuf(buf.clone()))
        .with_ansi(false)
        .with_max_level(tracing::Level::WARN)
        .finish();
    let _guard = tracing::subscriber::set_default(subscriber);

    let config = RpcClientConfig { data_max_concurrent_requests: Some(1), ..Default::default() };
    let client = RpcClient::new_with_config(&[LOCALHOST_A], &[LOCALHOST_A], config, None).unwrap();
    // Hold the single data permit so every call below gives up at its deadline.
    let _held = client.data_concurrency.acquire().await.unwrap();
    let deadline = || Some(Instant::now() + Duration::from_millis(20));

    // Positive control, self-healing against the interest-cache race: concurrent
    // subscriber-less tests can re-cache `never` for the WARN callsite, so rebuild
    // and retry until the control WARN is captured instead of flaking.
    let mut control_seen = false;
    for attempt in 0..20 {
        if attempt > 0 {
            tracing::callsite::rebuild_interest_cache();
        }
        let _ = tokio::time::timeout(
            Duration::from_secs(5),
            client.get_latest_block_number_with_deadline(deadline()),
        )
        .await
        .expect("give-up must not hang")
        .expect_err("held permit must exceed the deadline");
        if String::from_utf8_lossy(&buf.lock().unwrap()).contains("gave up on its deadline") {
            control_seen = true;
            break;
        }
    }
    assert!(control_seen, "positive control: the normal give-up WARN was never captured");

    buf.lock().unwrap().clear();
    let _ = tokio::time::timeout(
        Duration::from_secs(5),
        client.get_latest_block_number_best_effort(deadline()),
    )
    .await
    .expect("give-up must not hang")
    .expect_err("held permit must exceed the deadline");
    let logs = String::from_utf8_lossy(&buf.lock().unwrap()).to_string();
    assert!(
        !logs.contains("gave up on its deadline"),
        "best-effort give-up must log at debug, not WARN: {logs}",
    );
}

/// A stalled witness fetch's failure log must carry `block_number` even at the default `warn`
/// filter, proving the `warn`-level span propagates block context into the generic retry
/// loop's per-attempt logs (which have no block identifier of their own).
#[tokio::test]
async fn test_witness_failure_log_carries_block_number() {
    #[derive(Clone)]
    struct SharedBuf(Arc<std::sync::Mutex<Vec<u8>>>);
    impl std::io::Write for SharedBuf {
        fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
            self.0.lock().unwrap().extend_from_slice(bytes);
            Ok(bytes.len())
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }
    impl<'a> tracing_subscriber::fmt::MakeWriter<'a> for SharedBuf {
        type Writer = SharedBuf;
        fn make_writer(&'a self) -> Self::Writer {
            self.clone()
        }
    }

    let buf = Arc::new(std::sync::Mutex::new(Vec::<u8>::new()));
    let subscriber = tracing_subscriber::fmt()
        .with_writer(SharedBuf(buf.clone()))
        .with_ansi(false)
        .with_max_level(tracing::Level::WARN)
        .finish();
    let _guard = tracing::subscriber::set_default(subscriber);

    // Stalled endpoint: accepts the TCP connection but never replies, so the per-attempt
    // timeout fires and the retry loop emits its stall WARN — the log we assert on.
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let stalled_url = format!("http://{}/", listener.local_addr().unwrap());
    let _listener = listener;
    let config = RpcClientConfig {
        per_attempt_timeout: Duration::from_millis(50),
        rpc_retry: BackoffPolicy::new(Duration::from_millis(1), Duration::from_millis(2)),
        ..Default::default()
    };
    let client =
        RpcClient::new_with_config(&[&stalled_url], &[&stalled_url], config, None).unwrap();

    // `deadline = None` so every per-attempt timeout emits the stall WARN (no deadline branch
    // can steal it). The unbounded retry runs as a background task while the test polls the
    // captured logs and finishes on the first stall WARN that carries the span context.
    //
    // Two hardenings, both observed failure modes rather than paranoia:
    // - No fixed wall-clock window around the fetch: a loaded runner can delay the first 50 ms
    //   attempt timeout past any fixed budget.
    // - Concurrent tests drive these same span/event callsites with no subscriber installed, which
    //   can race `set_default`'s interest-cache rebuild and re-cache a stale `never` for the span
    //   callsite — every span created afterwards on this thread is `none` and the WARNs lose their
    //   `block_number` field. Periodically rebuilding the interest cache and respawning the fetch
    //   creates a fresh span under the repaired cache, so the test self-heals instead of flaking.
    // 60 spawns × 20 polls × 25 ms = a 30 s give-up ceiling with a ~500 ms respawn cadence;
    // the happy path exits on the first poll after the first ~50 ms attempt timeout.
    let spawn_fetch = || {
        let client = client.clone();
        tokio::spawn(async move {
            let _ = client.get_witness_light_with_deadline(4242, B256::ZERO, None).await;
        })
    };
    let mut logs = String::new();
    let mut found = false;
    for attempt in 0..60 {
        if attempt > 0 {
            tracing::callsite::rebuild_interest_cache();
            buf.lock().unwrap().clear();
        }
        let fetch = spawn_fetch();
        for _ in 0..20 {
            tokio::time::sleep(Duration::from_millis(25)).await;
            logs = String::from_utf8(buf.lock().unwrap().clone()).unwrap();
            if logs.contains("block_number") && logs.contains("4242") {
                found = true;
                break;
            }
        }
        fetch.abort();
        if found {
            break;
        }
    }
    assert!(found, "witness failure log must carry the block_number span field, got:\n{logs}");
}

/// The deserializer seeds each envelope's cached hash from the RPC `hash` field, so
/// `trie_hash()` reproduces the claim by construction; only keccak over the envelope's own
/// encoding can tell a hash that does not belong to the bytes. Forging one hash leaves the
/// transactions root intact, so the hash check is the only thing that rejects the block.
/// Index 0 is asserted to be the deposit (`Sealed`) and the last index a signed envelope, so
/// a fixture change cannot silently drop either `trie_hash` override from coverage.
#[test]
fn verify_block_integrity_rejects_a_forged_transaction_hash() {
    use alloy_rpc_types_eth::BlockTransactions;

    let fx = TestFixtures::mainnet_shared();
    let block = fx
        .paired_blocks()
        .iter()
        .map(|(_, hash)| &fx.blocks[hash])
        .find(|block| !block.transactions.is_empty())
        .expect("a paired mainnet fixture with transactions");
    verify_block_integrity(block).expect("untampered fixture block verifies");

    let BlockTransactions::Full(txs) = &block.transactions else {
        panic!("fixture blocks carry full transactions");
    };
    let last = txs.len() - 1;
    for (index, is_deposit) in [(0, true), (last, false)] {
        assert_eq!(txs[index].inner.inner.inner().is_deposit(), is_deposit, "tx {index}");
        let mut json = serde_json::to_value(block).unwrap();
        json["transactions"][index]["hash"] = serde_json::to_value(B256::ZERO).unwrap();
        let forged: Block<Transaction> = serde_json::from_value(json).unwrap();
        let err = verify_block_integrity(&forged).unwrap_err();
        assert!(err.to_string().contains("Transaction hash mismatch"), "tx {index}: {err:?}");
    }
}
