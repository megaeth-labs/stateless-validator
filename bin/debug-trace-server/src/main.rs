//! Standalone RPC server for `debug_*` and `trace_*` methods using stateless SALT witness replay.
use std::{
    path::{Path, PathBuf},
    sync::Arc,
    time::Duration,
};

use alloy_genesis::Genesis;
use alloy_primitives::BlockHash;
use alloy_rpc_types_eth::BlockId;
use clap::Parser;
use eyre::Result;
use jsonrpsee::server::{Server, ServerConfig, middleware::rpc::RpcServiceBuilder};
use stateless_common::{R2WitnessTransport, RpcClient, RpcClientConfig};
use stateless_core::{
    BisectResolver, ChainStore, ContractStore, DivergenceLookups, PipelineConfig,
    chain_spec::ChainSpec, db::BlockMeta, pipeline::run_pipeline,
};
use stateless_db::ContractCache;
use tokio::task;
use tokio_util::sync::CancellationToken;
use tracing::{debug, error, info, instrument, warn};
mod block_data_cache;
mod chain_sync;
mod cli;
mod data_provider;
mod metrics;
mod middleware;
mod raw_json;
mod response_cache;
mod rpc;
mod server_db;
mod tracing_executor;
use block_data_cache::{BLOCK_DATA_CACHE_SHARDS, BlockDataCache};
use chain_sync::{TraceFetcher, TraceHooks, TraceProcessor};
use cli::{
    Args, MAX_REQUEST_BODY_SIZE, admin_bind_addr, old_block_witness_timeout_secs, validate_args,
    witness_endpoint_chain,
};
use data_provider::{DataProvider, NoopContractStore, WitnessFetchConfig};
use response_cache::ResponseCache;
use rpc::{
    admin,
    admission::{self, AdmissionLimiter},
    middleware as rpc_middleware,
    service::RpcContext,
};
use server_db::{BlockStore, ServerDB};
#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;
const TRACE_SERVER_DB_FILENAME: &str = "trace_server.redb";
fn jemalloc_str(s: &'static str) -> &'static str {
    s.trim_end_matches('\0')
}
fn log_allocator_config() {
    use tikv_jemalloc_ctl::{background_thread, config, opt, version};
    info!(
        version = version::read().ok().map(jemalloc_str),
        compiled_conf = config::malloc_conf::read().ok().map(jemalloc_str),
        background_thread = background_thread::read().ok(),
        narenas = opt::narenas::read().ok(),
        "Allocator: jemalloc"
    );
}
#[tokio::main]
async fn main() -> Result<()> {
    let args = Args::parse();
    let r2_cfg = validate_args(&args)?;
    let _log_guard = args.log.init_tracing()?;
    info!(listen_addr = %args.addr, "Debug-trace-server starting");
    log_allocator_config();
    if args.metrics_enabled {
        metrics::init_metrics(std::net::SocketAddr::from(([0, 0, 0, 0], args.metrics_port)))?;
        info!(metrics_port = args.metrics_port, "Metrics enabled");
    }
    let witness_apis = witness_endpoint_chain(&args);
    let witness_cfg = WitnessFetchConfig {
        witness_timeout: Duration::from_secs(args.witness_timeout),
        old_block_witness_timeout: Duration::from_secs(old_block_witness_timeout_secs(&args)),
        local_window: args.witness_local_window,
        generator_first: args.witness_generator_endpoint.is_some(),
    };
    let data_apis: Vec<&str> = args.rpc_endpoint.iter().map(String::as_str).collect();
    let def = RpcClientConfig::trace_server();
    let per_attempt =
        args.rpc_per_attempt_timeout_ms.map_or(def.per_attempt_timeout, Duration::from_millis);
    let rpc_retry = def.rpc_retry;
    let rpc_cfg = RpcClientConfig {
        data_max_concurrent_requests: args.data_max_concurrent_requests,
        witness_max_concurrent_requests: args.witness_max_concurrent_requests,
        per_attempt_timeout: per_attempt,
        witness_per_attempt_timeout: Some(Duration::from_secs(args.witness_timeout) / 2),
        ..def
    }
    .with_metrics(Arc::new(metrics::TraceRpcMetrics));
    let rpc_client =
        Arc::new(RpcClient::new_with_config(&data_apis, &witness_apis, rpc_cfg, None)?);
    let routing = witness_cfg.generator_first && witness_apis.len() >= 2;
    if routing && args.data_dir.is_some() {
        info!(
            witness_local_window = args.witness_local_window,
            skipped_endpoint = rpc_client.witness_provider_label(0).unwrap_or("<none>"),
            "Historical witnesses skip the internal generator endpoint"
        );
    } else if routing {
        warn!("Witness generator + fallback without --data-dir: historical routing inactive");
    }
    let r2_to = stateless_r2::fetch::FetchTimeouts {
        per_attempt,
        connect: args
            .r2_connect_timeout_ms
            .map_or(stateless_r2::fetch::DEFAULT_CONNECT_TIMEOUT, Duration::from_millis),
    };
    let r2 = R2WitnessTransport::from_config(
        r2_cfg,
        r2_to,
        rpc_retry,
        Arc::new(metrics::TraceRpcMetrics),
    )?;
    if let Some(t) = &r2 {
        info!(target = t.target_label(), origin = %t.origin(), bucket = %args.r2_bucket.as_deref().unwrap_or("-"), cf_access = args.r2_access_client_id.is_some(), connections = t.connections(), "Historical witness source: R2, RPC chain as fallback");
    }
    let server_db = init_validator_db(&args, &rpc_client).await?;
    let bstore: Option<Arc<dyn BlockStore>> =
        server_db.as_ref().map(|d| Arc::clone(d) as Arc<dyn BlockStore>);
    let cstore: Arc<dyn ContractStore> = server_db.as_ref().map_or_else(
        || Arc::new(NoopContractStore) as Arc<dyn ContractStore>,
        |d| Arc::clone(d) as Arc<dyn ContractStore>,
    );
    let bd_cache = if args.block_data_cache_max_size == 0 {
        warn!("Block-data cache disabled (max size = 0)");
        None
    } else {
        debug!(
            max_bytes = args.block_data_cache_max_size,
            shards = BLOCK_DATA_CACHE_SHARDS,
            "Block-data cache initialized"
        );
        Some(Arc::new(BlockDataCache::new(args.block_data_cache_max_size)))
    };
    let dp = Arc::new(
        DataProvider::new(
            rpc_client.clone(),
            bstore,
            bd_cache,
            Arc::new(ContractCache::new(cstore)),
            witness_cfg,
            Duration::from_secs(args.block_fetch_timeout),
            args.canonical_hash_memo_capacity as usize,
        )
        .with_r2_witness(r2.map(Arc::new)),
    );
    let spec = load_chain_spec(&args)?;
    let rcache = if args.response_cache_disabled {
        warn!("Response cache disabled");
        None
    } else {
        Some(ResponseCache::new(
            args.response_cache_max_size,
            args.response_cache_estimated_items as usize,
        ))
    };
    if let Some(db) = &server_db {
        let mut pcfg = PipelineConfig::default();
        (pcfg.concurrent_workers, pcfg.tip_buffer, pcfg.stale_reset_threshold) =
            (1, args.tip_buffer, Some(args.blocks_to_keep));
        let hooks = Arc::new(TraceHooks::new(
            Arc::clone(db) as Arc<dyn BlockStore>,
            rcache.clone(),
            dp.canonical_hash_memo(),
        ));
        let (fetcher, db_sync) =
            (Arc::new(TraceFetcher::new(Arc::clone(&rpc_client), routing)), Arc::clone(db));
        task::spawn(async move {
            if let Err(e) = run_pipeline(
                fetcher,
                db_sync,
                Arc::new(TraceProcessor),
                hooks,
                Arc::new(pcfg),
                CancellationToken::new(),
                BisectResolver,
            )
            .await
            {
                error!(error = %e, "Chain sync pipeline exited with error");
            }
        });
        let db_path =
            PathBuf::from(args.data_dir.as_deref().unwrap()).join(TRACE_SERVER_DB_FILENAME);
        let (db_p, keep, intv, max_sz, min_ret) = (
            Arc::clone(db),
            args.blocks_to_keep,
            Duration::from_secs(args.pruner_interval_secs),
            args.db_max_size,
            args.size_prune_min_retain,
        );
        task::spawn(async move {
            loop {
                run_prune_cycle(&db_p, keep, max_sz, min_ret, &db_path);
                tokio::time::sleep(intv).await;
            }
        });
    }
    let admission = (!args.admission_disabled).then(|| {
        AdmissionLimiter::new(
            args.admission_max_concurrent,
            args.admission_max_queue,
            args.admission_heavy_max_concurrent,
        )
    });
    match &admission {
        Some(l) => info!(
            max_concurrent = l.max_concurrent(),
            max_queue = l.max_queue(),
            heavy_max_concurrent = l.heavy_max_concurrent(),
            max_permit_wait_ms = dp.max_permit_wait().as_millis() as u64,
            max_response_size = args.max_response_size,
            max_batch_response_size = args.max_batch_response_size,
            worst_case_heavy_response_bytes =
                l.heavy_max_concurrent().saturating_mul(args.max_response_size),
            worst_case_response_bytes = l.max_concurrent().saturating_mul(args.max_response_size),
            "Admission control enabled"
        ),
        None => warn!("--admission-disabled: accepting unbounded concurrent work"),
    }
    let ctx = RpcContext::new(dp, spec, rcache, admission.clone(), args.max_response_size as usize);
    let wd = ctx.watch_dog().clone();
    task::spawn(
        async move { wd.run_checker(Duration::from_secs(5), Duration::from_secs(15)).await },
    );
    let module = ctx.into_rpc_module()?;
    assert_admission_covers_module(&module);
    let max_body = u32::try_from(args.max_batch_response_size).unwrap_or_else(|_| {
        warn!(requested = args.max_batch_response_size, applied = u32::MAX, "clamping batch cap");
        u32::MAX
    });
    let cfg = ServerConfig::builder()
        .max_response_body_size(max_body)
        .max_request_body_size(MAX_REQUEST_BODY_SIZE)
        .build();
    let rpc_mw = RpcServiceBuilder::new()
        .layer(rpc_middleware::ConcurrentBatchLayer::new(
            args.batch_item_concurrency as usize,
            max_body as usize,
        ))
        .option_layer(admission.clone().map(admission::AdmissionLayer::new));
    let server = Server::builder()
        .set_config(cfg)
        .set_rpc_middleware(rpc_mw)
        .set_http_middleware(middleware::http_middleware(!args.response_compression_disabled))
        .build(&args.addr)
        .await?;
    let (addr, handle) = (server.local_addr()?, server.start(module));
    match (admin_bind_addr(&args)?, admission) {
        (Some(a), Some(l)) => {
            admin::spawn(a, l, u64::from(args.batch_item_concurrency))?;
        }
        (Some(_), None) => warn!("--admin-addr set with --admission-disabled; skipping"),
        (None, _) => {}
    }
    info!(listen_addr = %addr, "Server started");
    handle.stopped().await;
    Ok(())
}
fn assert_admission_covers_module(module: &jsonrpsee::server::RpcModule<()>) {
    if let Some(name) = unregistered_method(module.method_names()) {
        panic!("method {name} registered on RPC module is absent from metrics::ALL_METHODS");
    }
}
fn unregistered_method<'a>(mut names: impl Iterator<Item = &'a str>) -> Option<&'a str> {
    names.find(|n| !metrics::is_registered(n))
}
#[instrument(skip_all, name = "init_db")]
async fn init_validator_db(args: &Args, rpc: &Arc<RpcClient>) -> Result<Option<Arc<ServerDB>>> {
    let Some(dir) = &args.data_dir else { return Ok(None) };
    let wd = PathBuf::from(dir);
    std::fs::create_dir_all(&wd)?;
    let db = Arc::new(ServerDB::new(wd.join(TRACE_SERVER_DB_FILENAME))?);
    if db.get_local_tip()?.is_some() {
        return Ok(Some(db));
    }
    let id = match &args.start_block {
        Some(s) => BlockId::Hash(s.parse::<BlockHash>()?.into()),
        None => BlockId::latest(),
    };
    let hdr = rpc.get_header(id, false).await;
    let anchor = BlockMeta::try_from_header(&hdr)
        .ok_or_else(|| eyre::eyre!("Block {} is missing withdrawals_root", hdr.hash))?;
    ChainStore::reset_to_anchor(&*db, &anchor)?;
    info!(block_hash = %hdr.hash, block_number = hdr.number, "Anchor block initialized");
    Ok(Some(db))
}
#[instrument(skip_all, name = "load_chain_spec")]
fn load_chain_spec(args: &Args) -> Result<Arc<ChainSpec>> {
    Ok(Arc::new(match &args.genesis_file {
        Some(p) => {
            ChainSpec::from_genesis(serde_json::from_str::<Genesis>(&std::fs::read_to_string(p)?)?)
        }
        None => ChainSpec::default(),
    }))
}
fn run_prune_cycle(db: &ServerDB, keep: u64, max_sz: u64, min_ret: u64, db_path: &Path) {
    let Ok(Some(tip)) = db.get_canonical_tip() else { return };
    let mut prune_before = tip.block_number.saturating_sub(keep);
    if let Err(e) = db.prune_history(prune_before) {
        warn!(error = %e, "Failed to prune old block data");
    }
    if max_sz > 0 {
        let floor = tip.block_number.saturating_sub(min_ret);
        while let Ok(m) = std::fs::metadata(db_path) &&
            m.len() > max_sz &&
            {
                prune_before = prune_before.saturating_add(100);
                prune_before < floor
            } &&
            matches!(db.prune_history(prune_before), Ok(n) if n > 0)
        {}
    }
    let earliest = db.get_earliest().ok().flatten().map_or(0, |(n, _)| n);
    ::metrics::gauge!("debug_trace.db_earliest_block", "scope" => "chain_sync")
        .set(earliest as f64);
    ::metrics::gauge!("debug_trace.db_latest_block", "scope" => "chain_sync")
        .set(tip.block_number as f64);
    if let Ok(Some(b)) = db.get_earliest_block_record() {
        ::metrics::gauge!("debug_trace.db_body_earliest_block", "scope" => "chain_sync")
            .set(b as f64);
    }
    if let Ok(m) = std::fs::metadata(db_path) {
        ::metrics::gauge!("debug_trace.db_size_bytes", "scope" => "chain_sync").set(m.len() as f64);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[cfg(target_os = "linux")]
    #[test]
    fn jemalloc_purges_in_the_background() {
        let conf = jemalloc_str(tikv_jemalloc_ctl::config::malloc_conf::read().unwrap());
        let mut d = conf.split(',').filter_map(|o| o.strip_prefix("background_thread:"));
        assert_eq!(d.next_back(), Some("true"), "compiled-in malloc_conf: {conf:?}");
    }
    #[test]
    fn admission_coverage_and_prune_floor() {
        let reg: Vec<&str> = metrics::ALL_METHODS
            .iter()
            .copied()
            .chain(metrics::TIMED_METHOD_ALIASES.iter().map(|(a, _)| *a))
            .collect();
        assert_eq!(unregistered_method(reg.iter().copied()), None);
        assert_eq!(
            unregistered_method(["debug_traceBlockByNumber", "debug_new"].into_iter()),
            Some("debug_new")
        );
        assert!(metrics::is_gated(metrics::METHOD_DEBUG_TRACE_BLOCK_BY_NUMBER));
        for e in
            [metrics::METHOD_DEBUG_GET_CACHE_STATUS, metrics::TIMED_METHOD_DEBUG_GET_CACHE_STATUS]
        {
            assert!(!metrics::is_gated(metrics::method_label(e)));
        }
        let dir = tempfile::tempdir().unwrap();
        let db_path = dir.path().join(TRACE_SERVER_DB_FILENAME);
        let db = ServerDB::new(&db_path).unwrap();
        use crate::server_db::test_support::{empty_light_witness, make_test_block};
        let bh = |n: u64| BlockHash::from(alloy_primitives::U256::from(n).to_be_bytes());
        let blocks: Vec<_> =
            (1..=500u64).map(|n| (make_test_block(n, bh(n)), empty_light_witness())).collect();
        let pairs: Vec<_> = blocks.iter().map(|(b, w)| (b, w)).collect();
        db.store_block_data(&pairs).unwrap();
        let metas: Vec<_> = (1..=500u64)
            .map(|n| BlockMeta {
                block_number: n,
                block_hash: bh(n),
                post_state_root: Default::default(),
                post_withdrawals_root: Default::default(),
            })
            .collect();
        ChainStore::advance_chain(&db, &metas).unwrap();
        run_prune_cycle(&db, 1_000, 1, 250, &db_path);
        for n in [250u64, 300, 500] {
            assert!(
                db.get_block_and_witness(bh(n)).is_ok() &&
                    ChainStore::get_block_hash(&db, n).unwrap().is_some()
            );
        }
        assert!(
            db.get_block_and_witness(bh(1)).is_err() &&
                ChainStore::get_block_hash(&db, 100).unwrap().is_none()
        );
    }
}
