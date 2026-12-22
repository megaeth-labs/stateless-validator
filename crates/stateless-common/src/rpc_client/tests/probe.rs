//! Multi-provider `call_data_probe` tests for nullable/unmined lookups
//! (`find_header_with_deadline` and `get_transaction_by_hash_with_deadline`).

use super::*;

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

/// Mock `eth_getTransactionByHash` endpoint: fails the first `fail_first` requests with a
/// synthetic RPC error, then returns `response` (`Some(tx)` or `None`).
async fn start_tx_by_hash_rpc(
    response: Option<Transaction>,
    fail_first: usize,
) -> (ServerHandle, String, Arc<AtomicUsize>) {
    let hits = Arc::new(AtomicUsize::new(0));
    let (handle, url) = serve((response, fail_first, Arc::clone(&hits)), |m| {
        m.register_method("eth_getTransactionByHash", |_params, (resp, fail_first, hits), _| {
            if hits.fetch_add(1, Ordering::Relaxed) < *fail_first {
                Err::<Option<Transaction>, _>(err_obj("synthetic tx error"))
            } else {
                Ok(resp.clone())
            }
        })
        .unwrap();
    })
    .await;
    (handle, url, hits)
}

/// Returns `(mined, pending, tx_hash, block_hash)` derived from the shared mainnet fixture so
/// tests exercise real `op_alloy_rpc_types::Transaction` JSON round-tripping.
fn fixture_mined_and_pending_tx() -> (Transaction, Transaction, B256, B256) {
    use op_alloy_network::TransactionResponse;

    let fx = TestFixtures::mainnet_shared();
    let block = fx
        .paired_blocks()
        .iter()
        .map(|(_, hash)| &fx.blocks[hash])
        .find(|block| !block.transactions.is_empty())
        .expect("a paired mainnet fixture with transactions");
    let mined = block.transactions.as_transactions().unwrap()[0].clone();
    let tx_hash = mined.tx_hash();
    let block_hash = mined.block_hash.expect("fixture tx must have block_hash");
    assert!(mined.transaction_index.is_some(), "fixture tx must have transaction_index");
    let mut pending = mined.clone();
    pending.block_hash = None;
    pending.transaction_index = None;
    (mined, pending, tx_hash, block_hash)
}

/// Multi-provider `[lagging_null, synced_mined]`: `get_transaction_by_hash_with_deadline` finds
/// the mined transaction regardless of which round-robin slot starts the probe, with zero backoff
/// sleep and zero retries on `null`.
#[tokio::test]
async fn get_tx_probes_remaining_providers_on_lagging_null() {
    use op_alloy_network::TransactionResponse;

    let (mined, _, tx_hash, block_hash) = fixture_mined_and_pending_tx();
    let (h_lag, url_lag, lag_hits) = start_tx_by_hash_rpc(None, 0).await;
    let (h_sync, url_sync, sync_hits) = start_tx_by_hash_rpc(Some(mined.clone()), 0).await;

    let (client, metrics) = metered_client(
        &[url_lag.as_str(), url_sync.as_str()],
        &[url_sync.as_str()],
        RpcClientConfig {
            rpc_retry: BackoffPolicy::new(Duration::from_secs(10), Duration::from_secs(10)),
            ..RpcClientConfig::trace_server()
        },
    );

    // Call 1 starts at slot 0 (`lagging_null`): settles slot 0 on `null`, immediately rotates
    // to slot 1 (`synced_mined`) with zero backoff, and returns the mined transaction.
    let start = Instant::now();
    let (tx, got_block) = client
        .get_transaction_by_hash_with_deadline(tx_hash, Some(start + Duration::from_secs(5)))
        .await
        .expect("must not time out")
        .expect("must not report pending")
        .expect("synced provider must supply the mined tx");
    assert_eq!(got_block, block_hash);
    assert_eq!(tx.tx_hash(), tx_hash);
    assert_eq!(tx.transaction_index, mined.transaction_index);
    assert!(start.elapsed() < Duration::from_secs(1), "null probe must not sleep");
    assert_eq!(
        (lag_hits.load(Ordering::Relaxed), sync_hits.load(Ordering::Relaxed)),
        (1, 1),
        "slot 0 must rotate to slot 1 on null",
    );
    assert!(metrics.retries.lock().unwrap().is_empty(), "null must not count as a retry");

    // Call 2 starts at slot 1 (`synced_mined`): succeeds immediately without touching slot 0.
    let start = Instant::now();
    let (tx, got_block) = client
        .get_transaction_by_hash_with_deadline(tx_hash, Some(start + Duration::from_secs(5)))
        .await
        .expect("must not time out")
        .expect("must not report pending")
        .expect("synced provider at slot 1 must succeed directly");
    assert_eq!(got_block, block_hash);
    assert_eq!(tx.tx_hash(), tx_hash);
    assert!(start.elapsed() < Duration::from_secs(1));
    assert_eq!(
        (lag_hits.load(Ordering::Relaxed), sync_hits.load(Ordering::Relaxed)),
        (1, 2),
        "slot 1 hit must not touch lagging slot 0",
    );
    assert!(metrics.retries.lock().unwrap().is_empty());

    h_lag.stop().unwrap();
    h_sync.stop().unwrap();
}

/// Multi-provider `[lagging_pending, synced_mined]`: a lagging replica that still sees the tx in
/// its mempool (missing `block_hash` or `transaction_index`) must not short-circuit as pending;
/// the probe settles that slot and finds the mined copy on the synced provider from either RR slot.
#[tokio::test]
async fn get_tx_probes_remaining_providers_on_lagging_pending() {
    use op_alloy_network::TransactionResponse;

    let (mined, pending, tx_hash, block_hash) = fixture_mined_and_pending_tx();
    let (h_lag, url_lag, lag_hits) = start_tx_by_hash_rpc(Some(pending), 0).await;
    let (h_sync, url_sync, sync_hits) = start_tx_by_hash_rpc(Some(mined.clone()), 0).await;

    let (client, metrics) = metered_client(
        &[url_lag.as_str(), url_sync.as_str()],
        &[url_sync.as_str()],
        RpcClientConfig {
            rpc_retry: BackoffPolicy::new(Duration::from_secs(10), Duration::from_secs(10)),
            ..RpcClientConfig::trace_server()
        },
    );

    // Call 1 starts at slot 0 (`lagging_pending`): skips pending and recovers mined tx from slot 1.
    let start = Instant::now();
    let (tx, got_block) = client
        .get_transaction_by_hash_with_deadline(tx_hash, Some(start + Duration::from_secs(5)))
        .await
        .expect("must not time out")
        .expect("synced mined copy must supersede lagging pending")
        .expect("mined tx must be returned");
    assert_eq!(got_block, block_hash);
    assert_eq!(tx.tx_hash(), tx_hash);
    assert_eq!(tx.transaction_index, mined.transaction_index);
    assert!(start.elapsed() < Duration::from_secs(1), "pending probe must not sleep");
    assert_eq!((lag_hits.load(Ordering::Relaxed), sync_hits.load(Ordering::Relaxed)), (1, 1));
    assert!(metrics.retries.lock().unwrap().is_empty());

    // Call 2 starts at slot 1 (`synced_mined`): succeeds directly without touching slot 0.
    let start = Instant::now();
    let (_, got_block) = client
        .get_transaction_by_hash_with_deadline(tx_hash, Some(start + Duration::from_secs(5)))
        .await
        .expect("must not time out")
        .expect("must not report pending")
        .expect("mined tx must be returned");
    assert_eq!(got_block, block_hash);
    assert!(start.elapsed() < Duration::from_secs(1));
    assert_eq!((lag_hits.load(Ordering::Relaxed), sync_hits.load(Ordering::Relaxed)), (1, 2));

    h_lag.stop().unwrap();
    h_sync.stop().unwrap();

    // Partial-pending edge case (`block_hash = Some`, `transaction_index = None`): also settled
    // as unmined so the synced provider supplies the complete mined transaction.
    let mut partial = mined.clone();
    partial.transaction_index = None;
    let (h_part, url_part, part_hits) = start_tx_by_hash_rpc(Some(partial), 0).await;
    let (h_sync, url_sync, sync_hits) = start_tx_by_hash_rpc(Some(mined.clone()), 0).await;
    let client = RpcClient::new_with_config(
        &[url_part.as_str(), url_sync.as_str()],
        &[url_sync.as_str()],
        RpcClientConfig {
            rpc_retry: BackoffPolicy::new(Duration::from_secs(10), Duration::from_secs(10)),
            ..RpcClientConfig::trace_server()
        },
        None,
    )
    .unwrap();
    let (tx, got_block) = client
        .get_transaction_by_hash_with_deadline(
            tx_hash,
            Some(Instant::now() + Duration::from_secs(5)),
        )
        .await
        .expect("must not time out")
        .expect("synced mined copy must supersede partial pending")
        .expect("mined tx must be returned");
    assert_eq!(got_block, block_hash);
    assert_eq!(tx.transaction_index, mined.transaction_index);
    assert_eq!((part_hits.load(Ordering::Relaxed), sync_hits.load(Ordering::Relaxed)), (1, 1));
    h_part.stop().unwrap();
    h_sync.stop().unwrap();
}

/// When every configured data provider settles without a mined copy, the call completes in exact
/// `N` requests with zero backoff and zero retries:
/// - All `null` -> `Ok(Ok(None))`
/// - `[pending, null]` (from either RR start) and all `pending` -> `Ok(Err(pending))`
#[tokio::test]
async fn get_tx_all_null_or_pending_settles_without_backoff() {
    let (_, pending, tx_hash, _) = fixture_mined_and_pending_tx();
    let slow_backoff = || RpcClientConfig {
        rpc_retry: BackoffPolicy::new(Duration::from_secs(10), Duration::from_secs(10)),
        ..RpcClientConfig::trace_server()
    };

    // 1. All `null` across 3 providers -> `Ok(Ok(None))` in exact 3 calls, 0 backoff, 0 retries.
    let (h0, url0, hits0) = start_tx_by_hash_rpc(None, 0).await;
    let (h1, url1, hits1) = start_tx_by_hash_rpc(None, 0).await;
    let (h2, url2, hits2) = start_tx_by_hash_rpc(None, 0).await;
    let (client, metrics) = metered_client(
        &[url0.as_str(), url1.as_str(), url2.as_str()],
        &[url0.as_str()],
        slow_backoff(),
    );
    for expected_each in [1usize, 2usize] {
        let start = Instant::now();
        let res = client
            .get_transaction_by_hash_with_deadline(tx_hash, Some(start + Duration::from_secs(5)))
            .await
            .expect("all-null must not time out")
            .expect("all-null must not report pending");
        assert!(res.is_none());
        assert!(start.elapsed() < Duration::from_secs(1), "all-null must not backoff-sleep");
        assert_eq!(
            [
                hits0.load(Ordering::Relaxed),
                hits1.load(Ordering::Relaxed),
                hits2.load(Ordering::Relaxed),
            ],
            [expected_each; 3],
        );
    }
    assert!(metrics.retries.lock().unwrap().is_empty());
    assert!(metrics.deadlines.lock().unwrap().is_empty());
    {
        let attempts = metrics.attempts.lock().unwrap();
        assert_eq!(attempts.len(), 6);
        assert!(
            attempts
                .iter()
                .all(|(m, _, o)| *m == RpcMethod::EthGetTransactionByHash && o.is_success())
        );
    }
    h0.stop().unwrap();
    h1.stop().unwrap();
    h2.stop().unwrap();

    // 2. `[pending, null]` (tested from both RR starting slots) -> `Ok(Err(pending))` in 2 calls.
    let (hp, url_p, p_hits) = start_tx_by_hash_rpc(Some(pending.clone()), 0).await;
    let (hn, url_n, n_hits) = start_tx_by_hash_rpc(None, 0).await;
    let (client, metrics) =
        metered_client(&[url_p.as_str(), url_n.as_str()], &[url_p.as_str()], slow_backoff());
    for expected_each in [1usize, 2usize] {
        let start = Instant::now();
        let err = client
            .get_transaction_by_hash_with_deadline(tx_hash, Some(start + Duration::from_secs(5)))
            .await
            .expect("settled pending+null must not time out")
            .expect_err("any pending provider without a mined copy must yield pending Err");
        assert!(err.to_string().contains("is pending"), "unexpected error: {err}");
        assert!(start.elapsed() < Duration::from_secs(1), "pending+null must not backoff-sleep");
        assert_eq!(
            (p_hits.load(Ordering::Relaxed), n_hits.load(Ordering::Relaxed)),
            (expected_each, expected_each),
        );
    }
    assert!(metrics.retries.lock().unwrap().is_empty());
    assert!(metrics.deadlines.lock().unwrap().is_empty());
    hp.stop().unwrap();
    hn.stop().unwrap();

    // 3. All `pending` across 2 providers -> `Ok(Err(pending))` in exact 2 calls, 0 backoff.
    let (hp0, url_p0, p0_hits) = start_tx_by_hash_rpc(Some(pending.clone()), 0).await;
    let (hp1, url_p1, p1_hits) = start_tx_by_hash_rpc(Some(pending), 0).await;
    let (client, metrics) =
        metered_client(&[url_p0.as_str(), url_p1.as_str()], &[url_p0.as_str()], slow_backoff());
    let start = Instant::now();
    let err = client
        .get_transaction_by_hash_with_deadline(tx_hash, Some(start + Duration::from_secs(5)))
        .await
        .expect("all-pending must not time out")
        .expect_err("all-pending must yield pending Err");
    assert!(err.to_string().contains("is pending"), "unexpected error: {err}");
    assert!(start.elapsed() < Duration::from_secs(1), "all-pending must not backoff-sleep");
    assert_eq!((p0_hits.load(Ordering::Relaxed), p1_hits.load(Ordering::Relaxed)), (1, 1));
    assert!(metrics.retries.lock().unwrap().is_empty());
    assert!(metrics.deadlines.lock().unwrap().is_empty());
    hp0.stop().unwrap();
    hp1.stop().unwrap();
}

/// Mixed `null`/pending + transient/persistent error invariants:
/// 1. `[lagging_null, transient_err -> mined]` and `[lagging_pending, transient_err -> mined]`
///    (plus reversed start order) retry the failing provider and recover the mined transaction
///    while probing the settled provider at most once.
/// 2. `[lagging_pending, transient_err -> null]` settles to `Ok(Err(pending))` once the failing
///    provider recovers with `null`, preserving `saw_pending` across rounds.
/// 3. `[lagging_null, persistent_err]` and `[lagging_pending, persistent_err]` both return
///    `Err(RpcDeadlineExceeded)` when `deadline` fires rather than misclassifying the error.
#[tokio::test]
async fn get_tx_retries_transient_error_despite_other_provider_null_or_pending() {
    let (mined, pending, tx_hash, block_hash) = fixture_mined_and_pending_tx();
    let fast_retry = || RpcClientConfig {
        rpc_retry: BackoffPolicy::new(Duration::from_millis(5), Duration::from_millis(10)),
        ..RpcClientConfig::trace_server()
    };

    // 1a & 1b. `[settled (null or pending), transient_err -> mined]` recovers mined tx.
    for settled_resp in [None, Some(pending.clone())] {
        let (h_set, url_set, set_hits) = start_tx_by_hash_rpc(settled_resp, 0).await;
        let (h_flaky, url_flaky, flaky_hits) = start_tx_by_hash_rpc(Some(mined.clone()), 1).await;
        let client = RpcClient::new_with_config(
            &[url_set.as_str(), url_flaky.as_str()],
            &[url_flaky.as_str()],
            fast_retry(),
            None,
        )
        .unwrap();
        let (_, got_block) = client
            .get_transaction_by_hash_with_deadline(
                tx_hash,
                Some(Instant::now() + Duration::from_secs(5)),
            )
            .await
            .expect("must recover after transient error")
            .expect("must recover mined tx, not pending")
            .expect("must recover mined tx, not None");
        assert_eq!(got_block, block_hash);
        assert_eq!(set_hits.load(Ordering::Relaxed), 1, "settled provider probed at most once");
        assert_eq!(
            flaky_hits.load(Ordering::Relaxed),
            2,
            "failing provider retried until recovery"
        );
        h_set.stop().unwrap();
        h_flaky.stop().unwrap();
    }

    // 1c. Reversed order: `[transient_err -> mined, lagging_pending]`.
    let (h_flaky, url_flaky, flaky_hits) = start_tx_by_hash_rpc(Some(mined), 1).await;
    let (h_pend, url_pend, pend_hits) = start_tx_by_hash_rpc(Some(pending.clone()), 0).await;
    let client = RpcClient::new_with_config(
        &[url_flaky.as_str(), url_pend.as_str()],
        &[url_flaky.as_str()],
        fast_retry(),
        None,
    )
    .unwrap();
    let (_, got_block) = client
        .get_transaction_by_hash_with_deadline(
            tx_hash,
            Some(Instant::now() + Duration::from_secs(5)),
        )
        .await
        .expect("must recover after transient error")
        .expect("must recover mined tx, not pending")
        .expect("must recover mined tx, not None");
    assert_eq!(got_block, block_hash);
    assert_eq!(flaky_hits.load(Ordering::Relaxed), 2);
    assert_eq!(pend_hits.load(Ordering::Relaxed), 1);
    h_flaky.stop().unwrap();
    h_pend.stop().unwrap();

    // 2. `[lagging_pending, transient_err -> null]` settles to `Ok(Err(pending))` across rounds.
    let (h_pend, url_pend, pend_hits) = start_tx_by_hash_rpc(Some(pending.clone()), 0).await;
    let (h_flaky_null, url_flaky_null, flaky_null_hits) = start_tx_by_hash_rpc(None, 1).await;
    let client = RpcClient::new_with_config(
        &[url_pend.as_str(), url_flaky_null.as_str()],
        &[url_pend.as_str()],
        fast_retry(),
        None,
    )
    .unwrap();
    let err = client
        .get_transaction_by_hash_with_deadline(
            tx_hash,
            Some(Instant::now() + Duration::from_secs(5)),
        )
        .await
        .expect("must settle once failing provider recovers with null")
        .expect_err("must preserve saw_pending across retry rounds");
    assert!(err.to_string().contains("is pending"), "unexpected error: {err}");
    assert_eq!(pend_hits.load(Ordering::Relaxed), 1, "settled pending provider skipped on retry");
    assert_eq!(flaky_null_hits.load(Ordering::Relaxed), 2);
    h_pend.stop().unwrap();
    h_flaky_null.stop().unwrap();

    // 3. `[lagging_null, persistent_err]` and `[lagging_pending, persistent_err]` both exhaust
    //    `deadline` with `Err(RpcDeadlineExceeded)` rather than settling prematurely.
    for settled_resp in [None, Some(pending)] {
        let (h_set, url_set, set_hits) = start_tx_by_hash_rpc(settled_resp, 0).await;
        let (h_err, url_err, err_hits) = start_tx_by_hash_rpc(None, usize::MAX).await;
        let client = RpcClient::new_with_config(
            &[url_set.as_str(), url_err.as_str()],
            &[url_set.as_str()],
            fast_retry(),
            None,
        )
        .unwrap();
        let err = client
            .get_transaction_by_hash_with_deadline(
                tx_hash,
                Some(Instant::now() + Duration::from_millis(250)),
            )
            .await
            .expect_err("persistent error on one provider must not conclude null or pending");
        assert_eq!(err.method, RpcMethod::EthGetTransactionByHash);
        assert_eq!(set_hits.load(Ordering::Relaxed), 1, "settled provider must not be spammed");
        assert!(err_hits.load(Ordering::Relaxed) >= 2, "erroring provider must retry to deadline");
        h_set.stop().unwrap();
        h_err.stop().unwrap();
    }
}
