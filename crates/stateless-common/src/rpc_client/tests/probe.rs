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

/// HA-preserving mixed `null` + error invariants for `find_header` / `find_header_with_deadline`:
/// 1. `[healthy_null, persistent_err]` (and reversed `[persistent_err, healthy_null]`) with
///    `deadline = None` (`find_header`) terminates immediately with `None` instead of hanging
///    forever on a down/rate-limited backup.
/// 2. `[healthy_null, persistent_err]` (and reversed) with a 13s deadline settles cleanly in round
///    0 with `Ok(None)` without burning the deadline or sleeping in backoff.
/// 3. `[healthy_null, persistent_err, synced_header]` rotates past the failing backup in round 0
///    and still returns `Ok(Some(header))`.
/// 4. `[persistent_err, persistent_err]` (`unresolved == n`) still retries across rounds until
///    `deadline` expires with `Err(RpcDeadlineExceeded)`.
/// 5. `[transient_err -> synced_header, persistent_err]` (both failing in round 0) retries in round
///    1 and recovers `Ok(Some(header))`.
#[tokio::test]
async fn find_header_settles_with_healthy_null_and_retries_only_when_all_fail() {
    let known = consistent_header(99);
    let slow_backoff = || RpcClientConfig {
        rpc_retry: BackoffPolicy::new(Duration::from_secs(10), Duration::from_secs(10)),
        ..RpcClientConfig::trace_server()
    };
    let fast_retry = || RpcClientConfig {
        rpc_retry: BackoffPolicy::new(Duration::from_millis(5), Duration::from_millis(10)),
        ..RpcClientConfig::trace_server()
    };

    // 1. `[healthy_null, persistent_err]` and `[persistent_err, healthy_null]` with `deadline =
    //    None` terminate cleanly with `None` instead of hanging forever.
    for null_first in [true, false] {
        let (h_null, url_null, null_hits) = start_header_by_hash_rpc(None, 0).await;
        let (h_err, url_err, err_hits) = start_header_by_hash_rpc(None, usize::MAX).await;
        let urls = if null_first {
            [url_null.as_str(), url_err.as_str()]
        } else {
            [url_err.as_str(), url_null.as_str()]
        };
        let client =
            RpcClient::new_with_config(&urls, &[url_null.as_str()], slow_backoff(), None).unwrap();
        let start = Instant::now();
        let res = tokio::time::timeout(
            Duration::from_secs(2),
            client.find_header(B256::repeat_byte(0xcc).into(), true),
        )
        .await
        .expect("healthy null must settle instead of hanging forever on a failing backup");
        assert!(res.is_none());
        assert!(start.elapsed() < Duration::from_secs(1), "must settle without backoff sleep");
        assert_eq!(
            (null_hits.load(Ordering::Relaxed), err_hits.load(Ordering::Relaxed)),
            (1, 1),
            "null_first={null_first}: each provider must be probed once",
        );
        h_null.stop().unwrap();
        h_err.stop().unwrap();
    }

    // 2. `[healthy_null, persistent_err]` and `[persistent_err, healthy_null]` with a 13s deadline
    //    settle cleanly in round 0 without burning the deadline or sleeping.
    for null_first in [true, false] {
        let (h_null, url_null, null_hits) = start_header_by_hash_rpc(None, 0).await;
        let (h_err, url_err, err_hits) = start_header_by_hash_rpc(None, usize::MAX).await;
        let urls = if null_first {
            [url_null.as_str(), url_err.as_str()]
        } else {
            [url_err.as_str(), url_null.as_str()]
        };
        let (client, metrics) = metered_client(&urls, &[url_null.as_str()], slow_backoff());
        let start = Instant::now();
        let res = client
            .find_header_with_deadline(
                B256::repeat_byte(0xcd).into(),
                true,
                Some(start + Duration::from_secs(13)),
            )
            .await
            .expect("healthy null must settle instead of burning the 13s deadline");
        assert!(res.is_none());
        assert!(start.elapsed() < Duration::from_secs(1), "must not burn deadline or sleep");
        assert_eq!((null_hits.load(Ordering::Relaxed), err_hits.load(Ordering::Relaxed)), (1, 1));
        assert!(metrics.deadlines.lock().unwrap().is_empty());
        assert_eq!(
            metrics.retries.lock().unwrap().len(),
            usize::from(!null_first),
            "retry counted only when failing slot rotated to another provider in round 0",
        );
        h_null.stop().unwrap();
        h_err.stop().unwrap();
    }

    // 3. `[healthy_null, persistent_err, synced_header]` rotates past the failing backup in round 0
    //    and returns `Ok(Some(header))`.
    let (h_null, url_null, null_hits) = start_header_by_hash_rpc(None, 0).await;
    let (h_err, url_err, err_hits) = start_header_by_hash_rpc(None, usize::MAX).await;
    let (h_sync, url_sync, sync_hits) = start_header_by_hash_rpc(Some(known.clone()), 0).await;
    let client = RpcClient::new_with_config(
        &[url_null.as_str(), url_err.as_str(), url_sync.as_str()],
        &[url_sync.as_str()],
        slow_backoff(),
        None,
    )
    .unwrap();
    let start = Instant::now();
    let header = client
        .find_header_with_deadline(known.hash.into(), true, Some(start + Duration::from_secs(5)))
        .await
        .expect("must not time out")
        .expect("synced provider after failing backup must still be reached");
    assert_eq!(header.hash, known.hash);
    assert!(start.elapsed() < Duration::from_secs(1));
    assert_eq!(
        (
            null_hits.load(Ordering::Relaxed),
            err_hits.load(Ordering::Relaxed),
            sync_hits.load(Ordering::Relaxed),
        ),
        (1, 1, 1),
    );
    h_null.stop().unwrap();
    h_err.stop().unwrap();
    h_sync.stop().unwrap();

    // 4. `[persistent_err, persistent_err]` (`unresolved == n`) still retries to deadline.
    let (h_e0, url_e0, e0_hits) = start_header_by_hash_rpc(None, usize::MAX).await;
    let (h_e1, url_e1, e1_hits) = start_header_by_hash_rpc(None, usize::MAX).await;
    let client = RpcClient::new_with_config(
        &[url_e0.as_str(), url_e1.as_str()],
        &[url_e0.as_str()],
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
        .expect_err("all-erroring pool must retry to deadline");
    assert_eq!(err.method, RpcMethod::EthGetHeader);
    assert!(e0_hits.load(Ordering::Relaxed) >= 2 && e1_hits.load(Ordering::Relaxed) >= 2);
    h_e0.stop().unwrap();
    h_e1.stop().unwrap();

    // 5. `[transient_err -> synced_header, persistent_err]` (all fail in round 0) retries in round
    //    1 and recovers the header.
    let (h_flaky, url_flaky, flaky_hits) = start_header_by_hash_rpc(Some(known.clone()), 1).await;
    let (h_err, url_err, err_hits) = start_header_by_hash_rpc(None, usize::MAX).await;
    let client = RpcClient::new_with_config(
        &[url_flaky.as_str(), url_err.as_str()],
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
        .expect("must recover on round 1")
        .expect("recovered provider must supply header");
    assert_eq!(header.hash, known.hash);
    assert_eq!((flaky_hits.load(Ordering::Relaxed), err_hits.load(Ordering::Relaxed)), (2, 1));
    h_flaky.stop().unwrap();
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

/// HA-preserving mixed `null`/pending + error invariants for `get_transaction_by_hash` /
/// `get_transaction_by_hash_with_deadline`:
/// 1. `[healthy_null, persistent_err]` and `[healthy_pending, persistent_err]` (plus reversed
///    order) settle immediately in round 0 with both `deadline = None` and a 13s deadline without
///    burning the deadline or hanging forever, preserving `saw_pending`.
/// 2. `[healthy_null, persistent_err, synced_mined]` rotates past the failing backup in round 0 and
///    returns the mined transaction.
/// 3. `[persistent_err, persistent_err]` (`unresolved == n`) still retries across rounds until
///    `deadline` expires with `Err(RpcDeadlineExceeded)`.
/// 4. `[transient_err -> mined, persistent_err]` (all fail in round 0) retries in round 1 and
///    recovers the mined transaction.
#[tokio::test]
async fn get_tx_settles_with_healthy_null_or_pending_and_retries_only_when_all_fail() {
    let (mined, pending, tx_hash, block_hash) = fixture_mined_and_pending_tx();
    let slow_backoff = || RpcClientConfig {
        rpc_retry: BackoffPolicy::new(Duration::from_secs(10), Duration::from_secs(10)),
        ..RpcClientConfig::trace_server()
    };
    let fast_retry = || RpcClientConfig {
        rpc_retry: BackoffPolicy::new(Duration::from_millis(5), Duration::from_millis(10)),
        ..RpcClientConfig::trace_server()
    };

    // 1. `[healthy (null or pending), persistent_err]` and reversed order settle immediately under
    //    both `deadline = None` and a 13s deadline.
    for (settled_resp, expect_pending) in [(None, false), (Some(pending.clone()), true)] {
        for healthy_first in [true, false] {
            let (h_set, url_set, set_hits) = start_tx_by_hash_rpc(settled_resp.clone(), 0).await;
            let (h_err, url_err, err_hits) = start_tx_by_hash_rpc(None, usize::MAX).await;
            let urls = if healthy_first {
                [url_set.as_str(), url_err.as_str()]
            } else {
                [url_err.as_str(), url_set.as_str()]
            };
            let (client, metrics) = metered_client(&urls, &[url_set.as_str()], slow_backoff());

            // 1a. Unbounded (`deadline = None`) terminates cleanly instead of hanging forever.
            let start = Instant::now();
            let unbounded = tokio::time::timeout(
                Duration::from_secs(2),
                client.get_transaction_by_hash(tx_hash),
            )
            .await
            .expect("healthy null/pending must settle instead of hanging forever");
            if expect_pending {
                assert!(unbounded.unwrap_err().to_string().contains("is pending"));
            } else {
                assert!(unbounded.unwrap().is_none());
            }
            assert!(start.elapsed() < Duration::from_secs(1));

            // 1b. Bounded 13s deadline settles immediately without burning the deadline.
            let start = Instant::now();
            let bounded = client
                .get_transaction_by_hash_with_deadline(
                    tx_hash,
                    Some(start + Duration::from_secs(13)),
                )
                .await
                .expect("healthy null/pending must settle instead of burning 13s deadline");
            if expect_pending {
                assert!(bounded.unwrap_err().to_string().contains("is pending"));
            } else {
                assert!(bounded.unwrap().is_none());
            }
            assert!(start.elapsed() < Duration::from_secs(1));
            assert_eq!(
                (set_hits.load(Ordering::Relaxed), err_hits.load(Ordering::Relaxed)),
                (2, 2)
            );
            assert!(metrics.deadlines.lock().unwrap().is_empty());

            h_set.stop().unwrap();
            h_err.stop().unwrap();
        }
    }

    // 2. `[healthy_null, persistent_err, synced_mined]` rotates past the failing backup in round 0
    //    and returns the mined transaction.
    let (h_null, url_null, null_hits) = start_tx_by_hash_rpc(None, 0).await;
    let (h_err, url_err, err_hits) = start_tx_by_hash_rpc(None, usize::MAX).await;
    let (h_sync, url_sync, sync_hits) = start_tx_by_hash_rpc(Some(mined.clone()), 0).await;
    let client = RpcClient::new_with_config(
        &[url_null.as_str(), url_err.as_str(), url_sync.as_str()],
        &[url_sync.as_str()],
        slow_backoff(),
        None,
    )
    .unwrap();
    let start = Instant::now();
    let (_, got_block) = client
        .get_transaction_by_hash_with_deadline(tx_hash, Some(start + Duration::from_secs(5)))
        .await
        .expect("must not time out")
        .expect("must not report pending")
        .expect("synced provider after failing backup must supply mined tx");
    assert_eq!(got_block, block_hash);
    assert!(start.elapsed() < Duration::from_secs(1));
    assert_eq!(
        (
            null_hits.load(Ordering::Relaxed),
            err_hits.load(Ordering::Relaxed),
            sync_hits.load(Ordering::Relaxed),
        ),
        (1, 1, 1),
    );
    h_null.stop().unwrap();
    h_err.stop().unwrap();
    h_sync.stop().unwrap();

    // 3. `[persistent_err, persistent_err]` (`unresolved == n`) still retries to deadline.
    let (h_e0, url_e0, e0_hits) = start_tx_by_hash_rpc(None, usize::MAX).await;
    let (h_e1, url_e1, e1_hits) = start_tx_by_hash_rpc(None, usize::MAX).await;
    let client = RpcClient::new_with_config(
        &[url_e0.as_str(), url_e1.as_str()],
        &[url_e0.as_str()],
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
        .expect_err("all-erroring pool must retry to deadline");
    assert_eq!(err.method, RpcMethod::EthGetTransactionByHash);
    assert!(e0_hits.load(Ordering::Relaxed) >= 2 && e1_hits.load(Ordering::Relaxed) >= 2);
    h_e0.stop().unwrap();
    h_e1.stop().unwrap();

    // 4. `[transient_err -> mined, persistent_err]` (all fail in round 0) retries in round 1 and
    //    recovers the mined transaction.
    let (h_flaky, url_flaky, flaky_hits) = start_tx_by_hash_rpc(Some(mined), 1).await;
    let (h_err, url_err, err_hits) = start_tx_by_hash_rpc(None, usize::MAX).await;
    let client = RpcClient::new_with_config(
        &[url_flaky.as_str(), url_err.as_str()],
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
        .expect("must recover on round 1")
        .expect("must recover mined tx, not pending")
        .expect("must recover mined tx, not None");
    assert_eq!(got_block, block_hash);
    assert_eq!((flaky_hits.load(Ordering::Relaxed), err_hits.load(Ordering::Relaxed)), (2, 1));
    h_flaky.stop().unwrap();
    h_err.stop().unwrap();
}

/// Binds a TCP listener that accepts connections without ever replying (simulates a
/// TCP-stalled upstream endpoint). Keep the returned listener alive for the test duration.
fn start_stalled_tcp_endpoint() -> (std::net::TcpListener, String) {
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let url = format!("http://{}/", listener.local_addr().unwrap());
    (listener, url)
}

/// `call_data_probe` runs under `AttemptCap::ReserveHalf` so a TCP-stalled provider cannot
/// consume the entire caller deadline when `per_attempt_timeout > deadline` (e.g. default 20s vs
/// 13s `block_fetch_timeout`):
/// 1. `[lagging_null, stalled_no_reply, synced]` rotates past the stalled slot and succeeds from
///    `synced` for both `find_header_with_deadline` and `get_transaction_by_hash_with_deadline`.
/// 2. `[healthy_null, stalled_no_reply, healthy_null]` rotates past the stalled slot and settles
///    cleanly to `Ok(None)` without blowing the deadline.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn data_probe_reserve_half_rotates_past_stalled_provider() {
    let known = consistent_header(123);
    let (mined, _, tx_hash, block_hash) = fixture_mined_and_pending_tx();
    let (_stalled_listener, url_stalled) = start_stalled_tcp_endpoint();

    // `per_attempt_timeout (400ms) > deadline (260ms)`, matching the 20s vs 13s ratio:
    // under `AttemptCap::Fixed` the stalled slot would swallow all 260ms and blow the deadline;
    // under `AttemptCap::ReserveHalf` it gets ~130ms (`remaining / 2 >= 25ms`), leaving ~130ms
    // for the synced slot.
    let cfg = || RpcClientConfig {
        per_attempt_timeout: Duration::from_millis(400),
        rpc_retry: BackoffPolicy::new(Duration::from_secs(10), Duration::from_secs(10)),
        ..RpcClientConfig::trace_server()
    };
    let budget = Duration::from_millis(260);

    // 1a. `find_header_with_deadline` on `[lagging_null, stalled_no_reply, synced]`.
    let (h_lag, url_lag, lag_hits) = start_header_by_hash_rpc(None, 0).await;
    let (h_sync, url_sync, sync_hits) = start_header_by_hash_rpc(Some(known.clone()), 0).await;
    let (client, metrics) = metered_client(
        &[url_lag.as_str(), url_stalled.as_str(), url_sync.as_str()],
        &[url_sync.as_str()],
        cfg(),
    );
    let header = client
        .find_header_with_deadline(known.hash.into(), true, Some(Instant::now() + budget))
        .await
        .expect("ReserveHalf must rotate past stalled slot before deadline")
        .expect("synced provider at slot 2 must supply header");
    assert_eq!(header.hash, known.hash);
    assert_eq!((lag_hits.load(Ordering::Relaxed), sync_hits.load(Ordering::Relaxed)), (1, 1));
    assert!(metrics.deadlines.lock().unwrap().is_empty());
    {
        let outcomes: Vec<_> =
            metrics.attempts.lock().unwrap().iter().map(|(_, _, o)| *o).collect();
        assert_eq!(
            outcomes,
            vec![
                RpcAttemptOutcome::Success,
                RpcAttemptOutcome::Timeout,
                RpcAttemptOutcome::Success,
            ],
            "expected lagging_null(Success) -> stalled(Timeout) -> synced(Success)",
        );
    }
    h_lag.stop().unwrap();
    h_sync.stop().unwrap();

    // 1b. `get_transaction_by_hash_with_deadline` on `[lagging_null, stalled_no_reply, synced]`.
    let (h_lag, url_lag, lag_hits) = start_tx_by_hash_rpc(None, 0).await;
    let (h_sync, url_sync, sync_hits) = start_tx_by_hash_rpc(Some(mined), 0).await;
    let (client, metrics) = metered_client(
        &[url_lag.as_str(), url_stalled.as_str(), url_sync.as_str()],
        &[url_sync.as_str()],
        cfg(),
    );
    let (_, got_block) = client
        .get_transaction_by_hash_with_deadline(tx_hash, Some(Instant::now() + budget))
        .await
        .expect("ReserveHalf must rotate past stalled slot before deadline")
        .expect("must not report pending")
        .expect("synced provider at slot 2 must supply mined tx");
    assert_eq!(got_block, block_hash);
    assert_eq!((lag_hits.load(Ordering::Relaxed), sync_hits.load(Ordering::Relaxed)), (1, 1));
    assert!(metrics.deadlines.lock().unwrap().is_empty());
    {
        let outcomes: Vec<_> =
            metrics.attempts.lock().unwrap().iter().map(|(_, _, o)| *o).collect();
        assert_eq!(
            outcomes,
            vec![
                RpcAttemptOutcome::Success,
                RpcAttemptOutcome::Timeout,
                RpcAttemptOutcome::Success,
            ],
            "expected lagging_null(Success) -> stalled(Timeout) -> synced(Success)",
        );
    }
    h_lag.stop().unwrap();
    h_sync.stop().unwrap();

    // 2. `[healthy_null, stalled_no_reply, healthy_null]` rotates past the stalled slot and settles
    //    cleanly to `Ok(None)` without burning the full deadline.
    let (h_n0, url_n0, n0_hits) = start_header_by_hash_rpc(None, 0).await;
    let (h_n2, url_n2, n2_hits) = start_header_by_hash_rpc(None, 0).await;
    let (client, metrics) = metered_client(
        &[url_n0.as_str(), url_stalled.as_str(), url_n2.as_str()],
        &[url_n0.as_str()],
        cfg(),
    );
    let res = client
        .find_header_with_deadline(
            B256::repeat_byte(0xef).into(),
            true,
            Some(Instant::now() + budget),
        )
        .await
        .expect("ReserveHalf + healthy-null settlement must not blow the deadline");
    assert!(res.is_none());
    assert_eq!((n0_hits.load(Ordering::Relaxed), n2_hits.load(Ordering::Relaxed)), (1, 1));
    assert!(metrics.deadlines.lock().unwrap().is_empty());
    h_n0.stop().unwrap();
    h_n2.stop().unwrap();
}

/// All-slot HA regression for `round_robin_probe` + `AttemptCap::ReserveHalf`:
/// on a multi-second budget (`> FINAL_SLOT_RESERVE_HALF_MIN_ATTEMPT = 2s`, matching the
/// production 13s `block_fetch_timeout` < 20s `per_attempt_timeout` regime), regardless of which
/// `rr_start` (`0..N`) a call begins on — including when a TCP-stalled backup lands on the final
/// slot (`remaining_in_round == 0`) after healthy provider(s) already settled `Ok(None)`
/// (`unresolved < n`) — `ReserveHalf` bounds the stalled final slot to `max(remaining / 2, 2s)`
/// (`< remaining`) so it finishes as `Timeout` and settles cleanly to `Ok(None)` (or
/// `Ok(Err(pending))`) without blowing the deadline or recording a deadline give-up.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn data_probe_stalled_provider_settles_across_all_rr_starts() {
    let (_, pending, tx_hash, _) = fixture_mined_and_pending_tx();
    let (_stalled_listener, url_stalled) = start_stalled_tcp_endpoint();

    // `per_attempt_timeout (6s) > budget (2.8s) > FINAL_SLOT_RESERVE_HALF_MIN_ATTEMPT (2s)`:
    // non-final stalled slots get ~1.4s (`remaining / 2`), and final stalled slots get 2.0s
    // (`max(remaining / 2, 2s) < 2.8s`), leaving ~800ms of headroom so every stalled attempt
    // records `Timeout` and settles cleanly instead of hitting `DeadlineClamped`.
    // The 5 independent client matrices run concurrently via `tokio::join!` so wall time stays
    // bounded by the single longest 3-node matrix (~4.8s).
    let cfg = || RpcClientConfig {
        per_attempt_timeout: Duration::from_secs(6),
        rpc_retry: BackoffPolicy::new(Duration::from_secs(10), Duration::from_secs(10)),
        ..RpcClientConfig::trace_server()
    };
    let budget = Duration::from_millis(2800);
    let unknown_hash = B256::repeat_byte(0xf1);

    let two_node_header = async {
        let (h_null, url_null, null_hits) = start_header_by_hash_rpc(None, 0).await;
        let (client, metrics) =
            metered_client(&[url_null.as_str(), url_stalled.as_str()], &[url_null.as_str()], cfg());
        for rr_start in 0..2 {
            let res = client
                .find_header_with_deadline(unknown_hash.into(), true, Some(Instant::now() + budget))
                .await
                .unwrap_or_else(|e| panic!("2-node find_header rr_start={rr_start} failed: {e}"));
            assert!(res.is_none(), "2-node find_header rr_start={rr_start} must settle Ok(None)");
        }
        assert_eq!(null_hits.load(Ordering::Relaxed), 2);
        assert!(metrics.deadlines.lock().unwrap().is_empty(), "must record zero deadline give-ups");
        {
            let attempts = metrics.attempts.lock().unwrap();
            let stalled_outcomes: Vec<_> = attempts
                .iter()
                .filter(|(_, p, _)| p.starts_with("1:"))
                .map(|(_, _, o)| *o)
                .collect();
            assert_eq!(
                stalled_outcomes,
                vec![RpcAttemptOutcome::Timeout, RpcAttemptOutcome::Timeout],
                "ReserveHalf must bound stalled slot in both rr_start=0 (last) and rr_start=1 (first)",
            );
        }
        h_null.stop().unwrap();
    };

    let two_node_tx = |resp: Option<Transaction>, expect_pending: bool| {
        let url_stalled = url_stalled.clone();
        async move {
            let (h_ok, url_ok, ok_hits) = start_tx_by_hash_rpc(resp, 0).await;
            let (client, metrics) =
                metered_client(&[url_ok.as_str(), url_stalled.as_str()], &[url_ok.as_str()], cfg());
            for rr_start in 0..2 {
                let settled = client
                    .get_transaction_by_hash_with_deadline(tx_hash, Some(Instant::now() + budget))
                    .await
                    .unwrap_or_else(|e| {
                        panic!(
                            "2-node get_tx (pending={expect_pending}) rr_start={rr_start} failed: {e}"
                        )
                    });
                if expect_pending {
                    assert!(settled.unwrap_err().to_string().contains("is pending"));
                } else {
                    assert!(settled.unwrap().is_none());
                }
            }
            assert_eq!(ok_hits.load(Ordering::Relaxed), 2);
            assert!(metrics.deadlines.lock().unwrap().is_empty());
            {
                let attempts = metrics.attempts.lock().unwrap();
                let stalled_outcomes: Vec<_> = attempts
                    .iter()
                    .filter(|(_, p, _)| p.starts_with("1:"))
                    .map(|(_, _, o)| *o)
                    .collect();
                assert_eq!(
                    stalled_outcomes,
                    vec![RpcAttemptOutcome::Timeout, RpcAttemptOutcome::Timeout],
                    "pending={expect_pending}: stalled slot must bound to Timeout across all rr_starts",
                );
            }
            h_ok.stop().unwrap();
        }
    };

    let three_node_header = async {
        let (h_n0, url_n0, n0_hits) = start_header_by_hash_rpc(None, 0).await;
        let (h_n2, url_n2, n2_hits) = start_header_by_hash_rpc(None, 0).await;
        let (client, metrics) = metered_client(
            &[url_n0.as_str(), url_stalled.as_str(), url_n2.as_str()],
            &[url_n0.as_str()],
            cfg(),
        );
        for rr_start in 0..3 {
            let res = client
                .find_header_with_deadline(unknown_hash.into(), true, Some(Instant::now() + budget))
                .await
                .unwrap_or_else(|e| panic!("3-node find_header rr_start={rr_start} failed: {e}"));
            assert!(res.is_none(), "3-node find_header rr_start={rr_start} must settle Ok(None)");
        }
        assert_eq!((n0_hits.load(Ordering::Relaxed), n2_hits.load(Ordering::Relaxed)), (3, 3));
        assert!(metrics.deadlines.lock().unwrap().is_empty());
        {
            let attempts = metrics.attempts.lock().unwrap();
            let stalled_outcomes: Vec<_> = attempts
                .iter()
                .filter(|(_, p, _)| p.starts_with("1:"))
                .map(|(_, _, o)| *o)
                .collect();
            assert_eq!(stalled_outcomes, vec![RpcAttemptOutcome::Timeout; 3]);
        }
        h_n0.stop().unwrap();
        h_n2.stop().unwrap();
    };

    let three_node_tx = async {
        let (h_n0, url_n0, n0_hits) = start_tx_by_hash_rpc(None, 0).await;
        let (h_n2, url_n2, n2_hits) = start_tx_by_hash_rpc(None, 0).await;
        let (client, metrics) = metered_client(
            &[url_n0.as_str(), url_stalled.as_str(), url_n2.as_str()],
            &[url_n0.as_str()],
            cfg(),
        );
        for rr_start in 0..3 {
            let res = client
                .get_transaction_by_hash_with_deadline(tx_hash, Some(Instant::now() + budget))
                .await
                .unwrap_or_else(|e| panic!("3-node get_tx rr_start={rr_start} failed: {e}"))
                .expect("must not report pending");
            assert!(res.is_none(), "3-node get_tx rr_start={rr_start} must settle Ok(None)");
        }
        assert_eq!((n0_hits.load(Ordering::Relaxed), n2_hits.load(Ordering::Relaxed)), (3, 3));
        assert!(metrics.deadlines.lock().unwrap().is_empty());
        {
            let attempts = metrics.attempts.lock().unwrap();
            let stalled_outcomes: Vec<_> = attempts
                .iter()
                .filter(|(_, p, _)| p.starts_with("1:"))
                .map(|(_, _, o)| *o)
                .collect();
            assert_eq!(stalled_outcomes, vec![RpcAttemptOutcome::Timeout; 3]);
        }
        h_n0.stop().unwrap();
        h_n2.stop().unwrap();
    };

    tokio::join!(
        two_node_header,
        two_node_tx(None, false),
        two_node_tx(Some(pending), true),
        three_node_header,
        three_node_tx,
    );
}

/// Exact boundary tests for `AttemptCap::window` (including the 2s final-slot floor
/// `FINAL_SLOT_RESERVE_HALF_MIN_ATTEMPT`):
/// - With untried providers left (`remaining_in_round > 0`), halves down to 25ms.
/// - On the final slot after a healthy `Ok(None)` (`remaining_in_round == 0 && unresolved < n`),
///   hands budgets `<= 2s` (e.g. 30ms, 49ms, 120ms, 2s) whole to the last provider and bounds
///   budgets `> 2s` to `(remaining / 2).max(2s)` under `ceiling`.
/// - On the final slot with `unresolved == n` (all failing / non-probe / single-provider), takes
///   `remaining` whole under `ceiling`.
#[test]
fn reserve_half_window_math_and_final_slot_floor() {
    use super::retry::FINAL_SLOT_RESERVE_HALF_MIN_ATTEMPT;

    assert_eq!(FINAL_SLOT_RESERVE_HALF_MIN_ATTEMPT, Duration::from_secs(2));
    let cap = AttemptCap::ReserveHalf { ceiling: Duration::from_secs(20) };
    let ms = Duration::from_millis;

    // Deadline-less always uses the ceiling.
    assert_eq!(cap.window(None, 1, 2, 2), Duration::from_secs(20));
    assert_eq!(cap.window(None, 0, 1, 2), Duration::from_secs(20));

    // Untried providers remaining (`remaining_in_round > 0`): 25ms floor.
    assert_eq!(cap.window(Some(ms(40)), 1, 2, 2), ms(40));
    assert_eq!(cap.window(Some(ms(50)), 1, 2, 2), ms(25));
    assert_eq!(cap.window(Some(ms(120)), 1, 1, 3), ms(60));
    assert_eq!(cap.window(Some(ms(13_000)), 1, 2, 2), ms(6_500));
    assert_eq!(cap.window(Some(ms(50_000)), 1, 2, 2), ms(20_000));

    // Final slot after healthy `Ok(None)` (`remaining_in_round == 0 && unresolved < n`): 2s floor.
    for tight in [ms(30), ms(49), ms(120), ms(1_999), ms(2_000)] {
        assert_eq!(
            cap.window(Some(tight), 0, 1, 2),
            tight,
            "tight final-slot budget {tight:?} must be handed whole",
        );
    }
    assert_eq!(cap.window(Some(ms(2_001)), 0, 1, 2), ms(2_000));
    assert_eq!(cap.window(Some(ms(3_000)), 0, 1, 2), ms(2_000));
    assert_eq!(cap.window(Some(ms(4_000)), 0, 1, 2), ms(2_000));
    assert_eq!(cap.window(Some(ms(5_000)), 0, 1, 2), ms(2_500));
    assert_eq!(cap.window(Some(ms(13_000)), 0, 1, 2), ms(6_500));
    assert_eq!(cap.window(Some(ms(50_000)), 0, 1, 2), ms(20_000));

    // Tight ceiling still caps the final-slot floor.
    let small_cap = AttemptCap::ReserveHalf { ceiling: Duration::from_secs(1) };
    assert_eq!(small_cap.window(Some(ms(3_000)), 0, 1, 2), ms(1_000));

    // Final slot with `unresolved == n` (all failing / non-probe / single-provider): whole under
    // ceiling regardless of budget size.
    assert_eq!(cap.window(Some(ms(120)), 0, 2, 2), ms(120));
    assert_eq!(cap.window(Some(ms(13_000)), 0, 2, 2), ms(13_000));
    assert_eq!(cap.window(Some(ms(13_000)), 0, 1, 1), ms(13_000));
    assert_eq!(cap.window(Some(ms(50_000)), 0, 2, 2), ms(20_000));
}

/// On a tight remaining budget (`<= FINAL_SLOT_RESERVE_HALF_MIN_ATTEMPT = 2s`) with
/// `[lagging_null, synced_slow]`, the final slot receives the full remaining budget instead of
/// being halved, so an honest response exceeding `budget / 2` succeeds (`Ok(Some(...))`) rather
/// than timing out and falsely settling as `Ok(None)`.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn data_probe_final_slot_tight_budget_hands_full_remainder_to_last_provider() {
    let known = consistent_header(456);
    let (mined, _, tx_hash, block_hash) = fixture_mined_and_pending_tx();
    let cfg = || RpcClientConfig {
        per_attempt_timeout: Duration::from_secs(5),
        rpc_retry: BackoffPolicy::new(Duration::from_secs(10), Duration::from_secs(10)),
        ..RpcClientConfig::trace_server()
    };
    // `budget = 200ms <= 2s` and `delay = 120ms > budget / 2 (100ms)`: halving the final slot
    // would cut off the synced provider at ~100ms and falsely settle `Ok(None)`; handing the full
    // remaining budget lets the 120ms response succeed with 80ms of scheduling headroom.
    let budget = Duration::from_millis(200);
    let delay = Duration::from_millis(120);

    // 1. `find_header_with_deadline` on `[lagging_null, synced_120ms]`.
    let (h_lag, url_lag, lag_hits) = start_header_by_hash_rpc(None, 0).await;
    let sync_hits = Arc::new(AtomicUsize::new(0));
    let (h_sync, url_sync) = serve((known.clone(), Arc::clone(&sync_hits)), |m| {
        m.register_async_method("eth_getHeaderByHash", move |_params, ctx, _| async move {
            ctx.1.fetch_add(1, Ordering::Relaxed);
            tokio::time::sleep(delay).await;
            Ok::<Option<Header>, ErrorObjectOwned>(Some(ctx.0.clone()))
        })
        .unwrap();
    })
    .await;
    let (client, metrics) =
        metered_client(&[url_lag.as_str(), url_sync.as_str()], &[url_sync.as_str()], cfg());
    let header = client
        .find_header_with_deadline(known.hash.into(), true, Some(Instant::now() + budget))
        .await
        .expect("final slot must not time out when full remaining budget covers response")
        .expect("synced final provider must supply header instead of settling Ok(None)");
    assert_eq!(header.hash, known.hash);
    assert_eq!((lag_hits.load(Ordering::Relaxed), sync_hits.load(Ordering::Relaxed)), (1, 1));
    assert!(metrics.deadlines.lock().unwrap().is_empty());
    assert!(metrics.retries.lock().unwrap().is_empty());
    assert_eq!(
        metrics.attempts.lock().unwrap().iter().map(|(_, _, o)| *o).collect::<Vec<_>>(),
        vec![RpcAttemptOutcome::Success, RpcAttemptOutcome::Success],
    );
    h_lag.stop().unwrap();
    h_sync.stop().unwrap();

    // 2. `get_transaction_by_hash_with_deadline` on `[lagging_null, synced_120ms]`.
    let (h_lag, url_lag, lag_hits) = start_tx_by_hash_rpc(None, 0).await;
    let sync_hits = Arc::new(AtomicUsize::new(0));
    let (h_sync, url_sync) = serve((mined, Arc::clone(&sync_hits)), |m| {
        m.register_async_method("eth_getTransactionByHash", move |_params, ctx, _| async move {
            ctx.1.fetch_add(1, Ordering::Relaxed);
            tokio::time::sleep(delay).await;
            Ok::<Option<Transaction>, ErrorObjectOwned>(Some(ctx.0.clone()))
        })
        .unwrap();
    })
    .await;
    let (client, metrics) =
        metered_client(&[url_lag.as_str(), url_sync.as_str()], &[url_sync.as_str()], cfg());
    let (_, got_block) = client
        .get_transaction_by_hash_with_deadline(tx_hash, Some(Instant::now() + budget))
        .await
        .expect("final slot must not time out when full remaining budget covers response")
        .expect("must not report pending")
        .expect("synced final provider must supply mined tx instead of settling Ok(None)");
    assert_eq!(got_block, block_hash);
    assert_eq!((lag_hits.load(Ordering::Relaxed), sync_hits.load(Ordering::Relaxed)), (1, 1));
    assert!(metrics.deadlines.lock().unwrap().is_empty());
    assert!(metrics.retries.lock().unwrap().is_empty());
    assert_eq!(
        metrics.attempts.lock().unwrap().iter().map(|(_, _, o)| *o).collect::<Vec<_>>(),
        vec![RpcAttemptOutcome::Success, RpcAttemptOutcome::Success],
    );
    h_lag.stop().unwrap();
    h_sync.stop().unwrap();
}

/// `RpcAttemptOutcome::DeadlineClamped` ALWAYS records a deadline give-up and returns
/// `Err(RpcDeadlineExceeded)` — even on the final slot (`remaining_in_round == 0 && unresolved <
/// n`) after an earlier provider answered `Ok(None)`:
/// 1. `[lagging_null, slow/stalled]` on a tight 30ms budget returns `Err(RpcDeadlineExceeded)`
///    (NEVER silent `Ok(None)`) for both `find_header_with_deadline` and
///    `get_transaction_by_hash_with_deadline`, recording `[Success, DeadlineClamped]` and the
///    deadline give-up metric.
/// 2. `[lagging_null, stalled, synced]` (mid-round, `remaining_in_round == 1 > 0`) also surfaces
///    `Err(RpcDeadlineExceeded)` without contacting `synced`.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn data_probe_deadline_clamped_always_returns_deadline_exceeded() {
    let known = consistent_header(321);
    let (_, _, tx_hash, _) = fixture_mined_and_pending_tx();
    let (_stalled_listener, url_stalled) = start_stalled_tcp_endpoint();
    let cfg = || RpcClientConfig {
        per_attempt_timeout: Duration::from_millis(400),
        rpc_retry: BackoffPolicy::new(Duration::from_secs(10), Duration::from_secs(10)),
        ..RpcClientConfig::trace_server()
    };
    // 30ms < 2 * MIN_RESERVE_HALF_ATTEMPT (50ms) and <= FINAL_SLOT_RESERVE_HALF_MIN_ATTEMPT (2s):
    // hands the remaining tail to the stalled slot, deterministically producing `DeadlineClamped`.
    let tight_budget = Duration::from_millis(30);

    // 1a. Last slot (`remaining_in_round == 0 && unresolved < n`) for `find_header_with_deadline`
    //     -> `Err(RpcDeadlineExceeded)` (NOT silent `Ok(None)`).
    let (h_null, url_null, null_hits) = start_header_by_hash_rpc(None, 0).await;
    let (client, metrics) =
        metered_client(&[url_null.as_str(), url_stalled.as_str()], &[url_null.as_str()], cfg());
    let err = client
        .find_header_with_deadline(
            B256::repeat_byte(0xf2).into(),
            true,
            Some(Instant::now() + tight_budget),
        )
        .await
        .expect_err("last-slot DeadlineClamped must return RpcDeadlineExceeded, not Ok(None)");
    assert_eq!(err.method, RpcMethod::EthGetHeader);
    assert_eq!(null_hits.load(Ordering::Relaxed), 1);
    assert_eq!(*metrics.deadlines.lock().unwrap(), vec![RpcMethod::EthGetHeader]);
    assert!(
        metrics.retries.lock().unwrap().is_empty(),
        "must not count a retry on DeadlineClamped"
    );
    {
        let outcomes: Vec<_> =
            metrics.attempts.lock().unwrap().iter().map(|(_, _, o)| *o).collect();
        assert_eq!(
            outcomes,
            vec![RpcAttemptOutcome::Success, RpcAttemptOutcome::DeadlineClamped],
            "expected lagging_null(Success) -> stalled(DeadlineClamped)",
        );
    }
    h_null.stop().unwrap();

    // 1b. Last slot (`remaining_in_round == 0 && unresolved < n`) for
    //     `get_transaction_by_hash_with_deadline` -> `Err(RpcDeadlineExceeded)`.
    let (h_null, url_null, null_hits) = start_tx_by_hash_rpc(None, 0).await;
    let (client, metrics) =
        metered_client(&[url_null.as_str(), url_stalled.as_str()], &[url_null.as_str()], cfg());
    let err = client
        .get_transaction_by_hash_with_deadline(tx_hash, Some(Instant::now() + tight_budget))
        .await
        .expect_err("last-slot tx DeadlineClamped must return RpcDeadlineExceeded, not Ok(None)");
    assert_eq!(err.method, RpcMethod::EthGetTransactionByHash);
    assert_eq!(null_hits.load(Ordering::Relaxed), 1);
    assert_eq!(*metrics.deadlines.lock().unwrap(), vec![RpcMethod::EthGetTransactionByHash]);
    assert!(metrics.retries.lock().unwrap().is_empty());
    {
        let outcomes: Vec<_> =
            metrics.attempts.lock().unwrap().iter().map(|(_, _, o)| *o).collect();
        assert_eq!(
            outcomes,
            vec![RpcAttemptOutcome::Success, RpcAttemptOutcome::DeadlineClamped],
            "expected lagging_null(Success) -> stalled(DeadlineClamped)",
        );
    }
    h_null.stop().unwrap();

    // 2. Mid-round (`remaining_in_round == 1 > 0 && unresolved < n`) -> `Err(RpcDeadlineExceeded)`.
    let (h_null, url_null, null_hits) = start_header_by_hash_rpc(None, 0).await;
    let (h_sync, url_sync, sync_hits) = start_header_by_hash_rpc(Some(known.clone()), 0).await;
    let (client, metrics) = metered_client(
        &[url_null.as_str(), url_stalled.as_str(), url_sync.as_str()],
        &[url_sync.as_str()],
        cfg(),
    );
    let err = client
        .find_header_with_deadline(known.hash.into(), true, Some(Instant::now() + tight_budget))
        .await
        .expect_err("mid-round DeadlineClamped with untried provider must surface deadline error");
    assert_eq!(err.method, RpcMethod::EthGetHeader);
    assert_eq!((null_hits.load(Ordering::Relaxed), sync_hits.load(Ordering::Relaxed)), (1, 0));
    assert_eq!(*metrics.deadlines.lock().unwrap(), vec![RpcMethod::EthGetHeader]);
    h_null.stop().unwrap();
    h_sync.stop().unwrap();
}

/// On the final provider slot (`!has_next`), a per-attempt `Timeout` WARN must describe the actual
/// post-slot action (`"settling"` when `unresolved < n`, `"retrying after backoff"` when
/// `unresolved == n`) rather than falsely logging `"rotating"`.
#[tokio::test]
async fn final_slot_timeout_warn_does_not_claim_rotating() {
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

    let (_stalled_listener, url_stalled) = start_stalled_tcp_endpoint();
    let (h_null, url_null, _) = start_header_by_hash_rpc(None, 0).await;
    let cfg = RpcClientConfig {
        per_attempt_timeout: Duration::from_millis(35),
        rpc_retry: BackoffPolicy::new(Duration::from_millis(20), Duration::from_millis(20)),
        ..RpcClientConfig::trace_server()
    };

    // 1. `[healthy_null, stalled]` (final slot with `unresolved < n` -> settling, not rotating).
    // Self-heal against concurrent subscriber-less tests caching `never` on the WARN callsite.
    let mut saw_settling = false;
    for attempt in 0..20 {
        if attempt > 0 {
            tracing::callsite::rebuild_interest_cache();
        }
        buf.lock().unwrap().clear();
        let client = RpcClient::new_with_config(
            &[url_null.as_str(), url_stalled.as_str()],
            &[url_null.as_str()],
            cfg.clone(),
            None,
        )
        .unwrap();
        let res = client
            .find_header_with_deadline(
                B256::repeat_byte(0xf3).into(),
                true,
                Some(Instant::now() + Duration::from_millis(250)),
            )
            .await
            .expect("per_attempt_timeout ceiling must settle cleanly");
        assert!(res.is_none());
        let logged = String::from_utf8_lossy(&buf.lock().unwrap()).into_owned();
        assert!(
            !logged.contains("rotating"),
            "final slot settling log must not say rotating: {logged}"
        );
        if logged.contains("RPC final provider slot timed out, settling") {
            saw_settling = true;
            break;
        }
    }
    assert!(saw_settling, "expected settling WARN on final-slot Timeout");

    // 2. `[stalled]` (final slot with `unresolved == n` -> retrying after backoff, not rotating).
    let mut saw_retrying = false;
    for attempt in 0..20 {
        if attempt > 0 {
            tracing::callsite::rebuild_interest_cache();
        }
        buf.lock().unwrap().clear();
        let client = RpcClient::new_with_config(
            &[url_stalled.as_str()],
            &[url_stalled.as_str()],
            cfg.clone(),
            None,
        )
        .unwrap();
        let _ = client
            .find_header_with_deadline(
                B256::repeat_byte(0xf4).into(),
                true,
                Some(Instant::now() + Duration::from_millis(120)),
            )
            .await
            .expect_err("all-stalled pool must time out at deadline");
        let logged = String::from_utf8_lossy(&buf.lock().unwrap()).into_owned();
        assert!(
            !logged.contains("rotating"),
            "final slot retry log must not say rotating: {logged}"
        );
        if logged.contains("RPC final provider slot timed out, retrying after backoff") {
            saw_retrying = true;
            break;
        }
    }
    assert!(saw_retrying, "expected retrying-after-backoff WARN on final-slot Timeout");

    h_null.stop().unwrap();
}

/// Non-probe data fetches (`get_block_with_deadline` via `call_with_finish`) retain
/// `AttemptCap::Fixed(per_attempt_timeout)` rather than `ReserveHalf`: on an `N >= 2` pool, an
/// honest slow block transfer taking longer than `budget / 2` completes on the first provider
/// without being prematurely cut and duplicated onto the backup.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn non_probe_get_block_retains_fixed_attempt_cap_for_slow_honest_provider() {
    let hdr = consistent_header(77);
    let slow_hits = Arc::new(AtomicUsize::new(0));
    let delay = Duration::from_millis(360);
    let (h_slow, url_slow) = serve((hdr.clone(), Arc::clone(&slow_hits)), |m| {
        m.register_async_method("eth_getBlockByNumber", move |_params, ctx, _| async move {
            ctx.1.fetch_add(1, Ordering::Relaxed);
            tokio::time::sleep(delay).await;
            Ok::<_, ErrorObjectOwned>(block_stub(ctx.0.clone()))
        })
        .unwrap();
    })
    .await;
    let (h_fast, url_fast, fast_hits) = start_counting_block_rpc(hdr.clone()).await;

    // `budget = 600ms`, `per_attempt_timeout = 1200ms`, `delay = 360ms > budget / 2 (300ms)`:
    // under `ReserveHalf` slot 0 would be cut at 300ms and doubled onto slot 1; under `Fixed`
    // slot 0 receives `min(1200ms, 600ms) = 600ms` and succeeds in 1 attempt.
    let (client, metrics) = metered_client(
        &[url_slow.as_str(), url_fast.as_str()],
        &[url_fast.as_str()],
        RpcClientConfig {
            per_attempt_timeout: Duration::from_millis(1200),
            rpc_retry: BackoffPolicy::new(Duration::from_secs(10), Duration::from_secs(10)),
            ..RpcClientConfig::trace_server()
        },
    );

    let block = client
        .get_block_with_deadline(
            BlockId::number(77),
            false,
            Some(Instant::now() + Duration::from_millis(600)),
        )
        .await
        .expect("Fixed attempt cap must let honest slow get_block finish inside budget");
    assert_eq!(block.header.hash, hdr.hash);
    assert_eq!(
        (slow_hits.load(Ordering::Relaxed), fast_hits.load(Ordering::Relaxed)),
        (1, 0),
        "honest slow provider must succeed on first attempt without duplicating to backup",
    );
    assert!(metrics.retries.lock().unwrap().is_empty());
    assert!(metrics.deadlines.lock().unwrap().is_empty());
    assert_eq!(
        metrics.attempts.lock().unwrap().iter().map(|(_, _, o)| *o).collect::<Vec<_>>(),
        vec![RpcAttemptOutcome::Success],
    );

    h_slow.stop().unwrap();
    h_fast.stop().unwrap();
}
