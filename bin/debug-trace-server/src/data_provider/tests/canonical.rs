//! EIP-1898 `verify_canonical_hash` tests (RAM/DB/memo/upstream tiers, reorg-window DB gating,
//! single-flight coalescing, above-head orphan fast-fail, and multi-provider tip-lag probing).

use super::*;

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

/// `verify_canonical_hash` probes canonicality via `find_header_with_deadline` instead of spinning
/// on `get_header_with_deadline`:
/// 1. An above-head orphan hash (known to `eth_getHeaderByHash` at `tip + 1` while
///    `eth_getHeaderByNumber(tip + 1)` returns `null`) fast-fails in one call with
///    `NonCanonicalBlock` instead of retrying to the 13s deadline as `Timeout`.
/// 2. Multi-provider in-flight tip-lag (`[lagging_replica, synced_node]`) still verifies the
///    freshly mined canonical tip across both round-robin starting slots without backoff sleep.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn verify_canonical_hash_above_head_orphan_fast_fails_and_probes_tip_lag() {
    use std::sync::atomic::AtomicUsize;

    let orphan_height = 201u64;
    let mut orphan = consistent_header(orphan_height);
    orphan.inner.extra_data = alloy_primitives::Bytes::from_static(b"above-head-orphan");
    orphan.hash = orphan.hash_slow();

    let by_number_hits = Arc::new(AtomicUsize::new(0));
    let (srv_orphan, url_orphan) =
        stateless_test_utils::mock_rpc::serve((orphan.clone(), Arc::clone(&by_number_hits)), |m| {
            m.register_method("eth_getHeaderByHash", |params, (orphan, _), _| {
                let (h,): (B256,) = params.parse().unwrap();
                Ok::<_, jsonrpsee::types::ErrorObjectOwned>(
                    (h == orphan.hash).then(|| orphan.clone()),
                )
            })
            .unwrap();
            m.register_method("eth_getHeaderByNumber", |_, (_, hits), _| {
                hits.fetch_add(1, Ordering::Relaxed);
                Ok::<Option<alloy_rpc_types_eth::Header>, jsonrpsee::types::ErrorObjectOwned>(None)
            })
            .unwrap();
        })
        .await;

    // Enormous backoff + 5s deadline so any retry loop on `null` blows the 1s bound.
    let make_provider = |urls: &[&str]| {
        let cfg = RpcClientConfig {
            rpc_retry: BackoffPolicy::new(Duration::from_secs(10), Duration::from_secs(10)),
            ..RpcClientConfig::trace_server()
        };
        let rpc_client = Arc::new(RpcClient::new_with_config(urls, &[urls[0]], cfg, None).unwrap());
        DataProvider::new(
            rpc_client,
            None,
            None,
            test_support::noop_contract_cache(),
            WitnessFetchConfig::with_defaults(DEFAULT_WITNESS_TIMEOUT_SECS),
            Duration::from_secs(5),
            1024,
        )
    };

    // 1. Above-head orphan hash fast-fails as `NonCanonicalBlock` in a single by-number probe.
    let provider = make_provider(&[url_orphan.as_str()]);
    let start = Instant::now();
    let err = provider
        .verify_canonical_hash(orphan.hash, start + Duration::from_secs(5))
        .await
        .unwrap_err();
    assert!(
        matches!(
            err,
            DataProviderError::NonCanonicalBlock { block_hash, block_number }
                if block_hash == orphan.hash && block_number == orphan_height
        ),
        "expected NonCanonicalBlock for above-head orphan, got {err:?}",
    );
    assert_eq!(by_number_hits.load(Ordering::Relaxed), 1, "null header must not retry");
    assert!(start.elapsed() < Duration::from_secs(1), "must fast-fail, took {:?}", start.elapsed());
    srv_orphan.stop().unwrap();

    // 2. Multi-provider fresh-tip lag `[lagging_replica, synced_node]`: succeeds across both
    //    round-robin starting slots for `eth_getHeaderByNumber`.
    let fresh_tip = consistent_header(orphan_height);
    let lag_num_hits = Arc::new(AtomicUsize::new(0));
    let sync_num_hits = Arc::new(AtomicUsize::new(0));
    let (srv_lag, url_lag) =
        stateless_test_utils::mock_rpc::serve(Arc::clone(&lag_num_hits), |m| {
            m.register_method("eth_getHeaderByHash", |_, _, _| {
                Ok::<Option<alloy_rpc_types_eth::Header>, jsonrpsee::types::ErrorObjectOwned>(None)
            })
            .unwrap();
            m.register_method("eth_getHeaderByNumber", |_, hits, _| {
                hits.fetch_add(1, Ordering::Relaxed);
                Ok::<Option<alloy_rpc_types_eth::Header>, jsonrpsee::types::ErrorObjectOwned>(None)
            })
            .unwrap();
            m.register_method("eth_blockNumber", |_, _, _| {
                Ok::<_, jsonrpsee::types::ErrorObjectOwned>(format!("{:#x}", 200u64))
            })
            .unwrap();
        })
        .await;
    let (srv_sync, url_sync) = stateless_test_utils::mock_rpc::serve(
        (fresh_tip.clone(), Arc::clone(&sync_num_hits)),
        |m| {
            m.register_method("eth_getHeaderByHash", |params, (hdr, _), _| {
                let (h,): (B256,) = params.parse().unwrap();
                Ok::<_, jsonrpsee::types::ErrorObjectOwned>((h == hdr.hash).then(|| hdr.clone()))
            })
            .unwrap();
            m.register_method("eth_getHeaderByNumber", |_, (hdr, hits), _| {
                hits.fetch_add(1, Ordering::Relaxed);
                Ok::<_, jsonrpsee::types::ErrorObjectOwned>(Some(hdr.clone()))
            })
            .unwrap();
            m.register_method("eth_blockNumber", |_, (hdr, _), _| {
                Ok::<_, jsonrpsee::types::ErrorObjectOwned>(format!("{:#x}", hdr.number))
            })
            .unwrap();
        },
    )
    .await;

    let provider = make_provider(&[url_lag.as_str(), url_sync.as_str()]);
    // Call 1: `eth_getHeaderByHash` (`rr=0`: `lag` -> `sync`), `eth_getHeaderByNumber`
    // (`rr=1`: `sync`), and the throttled `eth_blockNumber` tip seed (`rr=0`: `lag`).
    // Call 2 & Call 3: `block_hash_to_number` hits RAM and `tip_seed` is throttled, so
    // `eth_getHeaderByNumber` exercises both `rr=1` (`sync`) and `rr=0` (`lag` -> `sync`).
    for call_idx in 0..3 {
        let start = Instant::now();
        let num = provider
            .verify_canonical_hash(fresh_tip.hash, start + Duration::from_secs(5))
            .await
            .unwrap_or_else(|e| panic!("call {call_idx} failed under tip lag: {e:?}"));
        assert_eq!(num, orphan_height);
        assert!(start.elapsed() < Duration::from_secs(1), "must not sleep on lagging null");
    }
    assert_eq!(
        (lag_num_hits.load(Ordering::Relaxed), sync_num_hits.load(Ordering::Relaxed)),
        (1, 3),
        "must probe lagging slot 0 and rotate immediately to synced slot 1",
    );
    srv_lag.stop().unwrap();
    srv_sync.stop().unwrap();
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
