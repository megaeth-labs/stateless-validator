//! Debug/Trace RPC Server
//!
//! # Overview
//! A standalone RPC server for `debug_*` and `trace_*` methods using stateless execution.
//! Data can be fetched from upstream RPC endpoints or from a local database with chain sync.
//! With the `--r2-*` flags every request-serving witness fetch tries the R2 bucket first,
//! falling back to the RPC chain; the chain itself routes by block age — historical blocks
//! skip the internal generator endpoint (which only retains a small recent window) and go
//! straight to the fallback endpoints. Chain-sync prefetch always uses the full chain.
//!
//! # Architecture
//! ```text
//! ┌─────────────────────────────────────────────────────────────────┐
//! │                        RPC Server                               │
//! │  Receives external requests, invokes executor, returns traces   │
//! │  ┌─────────────────────────────────────────────────────────┐   │
//! │  │            HTTP Response Cache                           │   │
//! │  │  Caches pre-serialized JSON responses (quick_cache)      │   │
//! │  └─────────────────────────────────────────────────────────┘   │
//! └─────────────────────────────────────────────────────────────────┘
//!                              │
//!                              ▼
//! ┌─────────────────────────────────────────────────────────────────┐
//! │                    Stateless Executor                           │
//! │  Replays blocks using witness data to generate transaction traces│
//! └─────────────────────────────────────────────────────────────────┘
//!                              │
//!                              ▼
//! ┌─────────────────────────────────────────────────────────────────┐
//! │                      DataProvider                               │
//! │  Multi-level lookup: Local DB → Remote RPC (with single-flight) │
//! └─────────────────────────────────────────────────────────────────┘
//! ```
//!
//! # Supported RPC Methods
//! - `debug_traceBlockByNumber` - Trace block execution by block number
//! - `debug_traceBlockByHash` - Trace block execution by block hash
//! - `debug_traceTransaction` - Trace a single transaction execution
//! - `trace_block` - Parity-style block tracing (flat call traces)
//! - `trace_transaction` - Parity-style transaction tracing
//! - `debug_getCacheStatus` - Query current response cache status
//!
//! # Operating Modes
//! - **Stateless mode**: Without `data_dir`, all data is fetched from remote RPC endpoints
//! - **Local cache mode**: With `data_dir`, enables chain sync to pre-fetch blocks into local DB

use std::{
    path::{Path, PathBuf},
    sync::Arc,
};

use alloy_primitives::BlockHash;
use alloy_rpc_types_eth::BlockId;
use clap::Parser;
use eyre::Result;
use jsonrpsee::server::{Server, ServerConfig, middleware::rpc::RpcServiceBuilder};
use stateless_common::{R2WitnessTransport, RpcClient, RpcClientConfig};
use stateless_core::{
    BisectResolver, ChainConfig, ChainStore, ContractStore, DivergenceLookups, PipelineConfig,
    db::BlockMeta, load_chain_config_from_file, pipeline::run_pipeline,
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
mod r2_witness;
mod raw_json;
mod response_cache;
mod rpc;
mod server_db;
mod tracing_executor;

use block_data_cache::{BLOCK_DATA_CACHE_SHARDS, BlockDataCache};
use cli::{
    Args, MAX_REQUEST_BODY_SIZE, admin_bind_addr, old_block_witness_timeout_secs, trace_limits,
    trace_max_concurrent, validate_args, witness_endpoint_chain,
};
use data_provider::{DataProvider, NoopContractStore, WitnessFetchConfig};
use r2_witness::R2WitnessSource;
use response_cache::{ResponseCache, ResponseCacheConfig};
use rpc::{
    admin,
    admission::{self, AdmissionLimiter},
    middleware as rpc_middleware,
    service::RpcContext,
};
use server_db::{BlockStore, ServerDB};

use crate::chain_sync::{TraceFetcher, TraceHooks, TraceProcessor};

/// jemalloc rather than the system allocator: under response- and block-data-cache churn, glibc
/// malloc keeps freed memory in its per-thread arenas, so RSS climbs to several times the caches'
/// accounted bytes while the live heap stays flat. `override_allocator_on_supported_platforms`
/// routes the C dependencies (zstd, aws-lc) through it too. On Linux, `background_threads` purges
/// freed pages off the request path; without it an arena only returns them while it keeps
/// allocating, so memory freed by a burst stays resident in every arena that then goes quiet.
#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

/// Logs the allocator configuration in force, whether or not metrics are enabled: `MALLOC_CONF`
/// can override the compiled-in defaults at deploy time, and nothing else shows what took
/// effect. A field jemalloc cannot report (background threads on macOS) is omitted.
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

/// Strips the NUL terminator `tikv-jemalloc-ctl`'s string reads keep from the C string.
fn jemalloc_str(s: &'static str) -> &'static str {
    s.trim_end_matches('\0')
}

/// Database filename for the trace server's local storage.
const TRACE_SERVER_DB_FILENAME: &str = "trace_server.redb";

#[tokio::main]
async fn main() -> Result<()> {
    let args = Args::parse();
    let r2_config = validate_args(&args)?;
    let r2_configured = r2_config.is_configured();
    let _log_guard = args.log.init_tracing()?;

    info!(
        listen_addr = %args.addr,
        "Debug-trace-server starting"
    );
    log_allocator_config();
    // The combined witness chain (generator first when configured) — the list actually fed to
    // the RPC client, not just the fallback flag values.
    let witness_apis = witness_endpoint_chain(&args);
    let witness_cfg = WitnessFetchConfig {
        witness_timeout: std::time::Duration::from_secs(args.witness_timeout),
        old_block_witness_timeout: std::time::Duration::from_secs(old_block_witness_timeout_secs(
            &args,
        )),
        local_window: args.witness_local_window,
        generator_first: args.witness_generator_endpoint.is_some(),
    };
    debug!(
        rpc_endpoints = ?args.rpc_endpoint,
        witness_endpoints = ?witness_apis,
        witness_generator_configured = witness_cfg.generator_first,
        witness_timeout_secs = args.witness_timeout,
        witness_old_block_timeout_secs = old_block_witness_timeout_secs(&args),
        witness_local_window = args.witness_local_window,
        r2_witness_configured = r2_configured,
        tip_buffer = args.tip_buffer,
        response_cache_disabled = args.response_cache_disabled,
        response_cache_max_size = args.response_cache_max_size,
        response_cache_estimated_items = args.response_cache_estimated_items,
        response_compression_disabled = args.response_compression_disabled,
        batch_item_concurrency = args.batch_item_concurrency,
        admission_disabled = args.admission_disabled,
        admission_max_concurrent = args.admission_max_concurrent,
        admission_max_queue = args.admission_max_queue,
        admission_heavy_max_concurrent = args.admission_heavy_max_concurrent,
        max_response_size = args.max_response_size,
        max_batch_response_size = args.max_batch_response_size,
        admin_addr = ?args.admin_addr,
        "Server configuration"
    );

    // Initialize metrics
    if args.metrics_enabled {
        let metrics_addr = std::net::SocketAddr::from(([0, 0, 0, 0], args.metrics_port));
        match metrics::init_metrics(metrics_addr) {
            Ok(_) => info!(metrics_port = args.metrics_port, "Metrics enabled"),
            Err(e) => {
                error!(error = %e, metrics_port = args.metrics_port, "Failed to initialize metrics");
                return Err(e);
            }
        }
    } else {
        debug!("Metrics disabled");
    }

    // Initialize components
    let data_apis: Vec<&str> = args.rpc_endpoint.iter().map(String::as_str).collect();
    let rpc_defaults = RpcClientConfig::trace_server();
    let per_attempt_timeout = args
        .rpc_per_attempt_timeout_ms
        .map(std::time::Duration::from_millis)
        .unwrap_or(rpc_defaults.per_attempt_timeout);
    let rpc_retry = rpc_defaults.rpc_retry;
    let rpc_config = RpcClientConfig {
        data_max_concurrent_requests: args.data_max_concurrent_requests,
        witness_max_concurrent_requests: args.witness_max_concurrent_requests,
        per_attempt_timeout,
        // Derived rather than flagged so it moves with --witness-timeout; a ceiling the
        // per-entry halving normally undercuts — the full contract lives on
        // `RpcClientConfig::witness_per_attempt_timeout`.
        witness_per_attempt_timeout: Some(std::time::Duration::from_secs(args.witness_timeout) / 2),
        ..rpc_defaults
    }
    .with_metrics(Arc::new(metrics::TraceRpcMetrics));
    let rpc_client =
        Arc::new(RpcClient::new_with_config(&data_apis, &witness_apis, rpc_config, None)?);

    // Load the chain config and fail fast on `eth_chainId` mismatch before touching local DB
    // state or serving traffic — prevents an omitted/wrong `--genesis-file` from silently
    // replaying blocks under the wrong chain ID / fork schedule and poisoning caches.
    let chain_id_timeout = startup_chain_id_timeout(
        per_attempt_timeout,
        data_apis.len(),
        std::time::Duration::from_secs(args.block_fetch_timeout),
    );
    let chain_config =
        load_and_verify_chain_config(args.genesis_file.as_deref(), &rpc_client, chain_id_timeout)
            .await?;

    // The same predicate `fetch_witness` evaluates per request: a declared generator plus at
    // least one fallback in the combined chain. Also handed to the chain-sync fetcher as its
    // frontier-routing switch.
    let routing_configured = witness_cfg.generator_first && witness_apis.len() >= 2;
    match (routing_configured, args.data_dir.is_some()) {
        (true, true) => info!(
            witness_local_window = args.witness_local_window,
            // The credential-stripped label, not the raw URL — configured endpoint URLs
            // may carry userinfo or token queries and this log line is info-level.
            skipped_endpoint = rpc_client.witness_provider_label(0).unwrap_or("<none>"),
            "Historical witnesses (at least the local window below the tip) skip the \
             internal generator endpoint"
        ),
        (true, false) => warn!(
            "Witness generator plus fallback endpoints but no --data-dir: historical witness \
             routing is inactive (block age is anchored to the local DB tip); all witness \
             fetches use the full endpoint chain"
        ),
        (false, _) => debug!(
            "No --witness-generator-endpoint (or no fallback endpoints); historical witness \
             routing disabled — witness endpoints are plain failover"
        ),
    }

    // Direct-from-R2 witness source — unsigned through a Cloudflare custom domain when
    // configured (h2-multiplexed, edge-cacheable), otherwise SigV4-signed against the bare
    // S3 endpoint. Which one, and with what values, is the verdict `validate_args` already
    // reached: clap carries no constraint here, so the shared validator is what rejects a bad
    // combination, by name. Shares the RPC path's per-attempt timeout and retry pacing.
    let r2_timeouts = stateless_r2::fetch::FetchTimeouts {
        per_attempt: per_attempt_timeout,
        connect: args
            .r2_connect_timeout_ms
            .map_or(stateless_r2::fetch::DEFAULT_CONNECT_TIMEOUT, std::time::Duration::from_millis),
    };
    let r2_transport = R2WitnessTransport::from_config(
        r2_config,
        r2_timeouts,
        rpc_retry,
        Arc::new(metrics::TraceRpcMetrics),
    )?;
    if let Some(transport) = &r2_transport {
        info!(
            target = transport.target_label(),
            origin = %transport.origin(),
            bucket = %args.r2_bucket.as_deref().unwrap_or("-"),
            cf_access = args.r2_access_client_id.is_some(),
            connections = transport.connections(),
            "Historical witness source: R2, RPC chain as fallback"
        );
    }
    let r2_witness_source = r2_transport.map(|t| Arc::new(R2WitnessSource::new(t)));

    let validator_db = init_validator_db(&args, &rpc_client).await?;

    // Keep concrete ServerDB for pipeline (needs Sized), and dyn BlockStore for data_provider
    let server_db: Option<Arc<ServerDB>> = validator_db;
    let block_store: Option<Arc<dyn BlockStore>> =
        server_db.as_ref().map(|db| Arc::clone(db) as Arc<dyn BlockStore>);

    // Contract cache: local-cache mode writes through to ServerDB, stateless mode is
    // memory-only via `NoopContractStore`. Either way every RPC-fetched contract is
    // cached for the lifetime of the process, so repeated trace requests skip RPC.
    let contract_store: Arc<dyn ContractStore> = match server_db.as_ref() {
        Some(db) => Arc::clone(db) as Arc<dyn ContractStore>,
        None => Arc::new(NoopContractStore),
    };
    let contract_cache = Arc::new(ContractCache::new(contract_store));

    let block_data_cache = if args.block_data_cache_max_size == 0 {
        warn!("Block-data cache disabled (max size = 0); every request re-resolves block data");
        None
    } else {
        debug!(
            max_bytes = args.block_data_cache_max_size,
            shards = BLOCK_DATA_CACHE_SHARDS,
            per_shard_budget = args.block_data_cache_max_size / BLOCK_DATA_CACHE_SHARDS as u64,
            "Block-data cache initialized; entries above the per-shard budget are never admitted"
        );
        Some(Arc::new(BlockDataCache::new(args.block_data_cache_max_size)))
    };

    let data_provider = Arc::new(
        DataProvider::new(
            rpc_client.clone(),
            block_store.clone(),
            block_data_cache,
            contract_cache,
            witness_cfg,
            std::time::Duration::from_secs(args.block_fetch_timeout),
            args.canonical_hash_memo_capacity as usize,
        )
        .with_r2_witness(r2_witness_source),
    );

    let response_cache = if args.response_cache_disabled {
        warn!(
            "Response cache disabled (--response-cache-disabled); every trace response will \
             be recomputed"
        );
        None
    } else {
        let cache = ResponseCache::new(ResponseCacheConfig::new(
            args.response_cache_max_size,
            args.response_cache_estimated_items as usize,
        ));
        debug!(
            max_bytes = args.response_cache_max_size,
            estimated_items = args.response_cache_estimated_items,
            "Response cache initialized"
        );
        Some(cache)
    };

    // Spawn background chain sync pipeline (if database is configured)
    if let Some(db) = &server_db {
        let shutdown = CancellationToken::new();
        debug!("Starting chain sync pipeline");

        // Spawn unified pipeline (fetch → process → advance with reorg restart).
        // `#[non_exhaustive]` on `PipelineConfig` rules out struct-update syntax across
        // the crate boundary; mutate a default instance instead.
        let mut pipeline_cfg = PipelineConfig::default();
        pipeline_cfg.concurrent_workers = 1;
        pipeline_cfg.tip_buffer = args.tip_buffer;
        pipeline_cfg.stale_reset_threshold = Some(args.blocks_to_keep);
        let config = Arc::new(pipeline_cfg);
        let processor = Arc::new(TraceProcessor);
        let hooks = Arc::new(TraceHooks::new(
            Arc::clone(db) as Arc<dyn BlockStore>,
            response_cache.clone(),
            data_provider.canonical_hash_memo(),
        ));
        let fetcher = Arc::new(TraceFetcher::new(Arc::clone(&rpc_client), routing_configured));
        task::spawn({
            let db = Arc::clone(db);
            let shutdown = shutdown.clone();
            async move {
                if let Err(e) =
                    run_pipeline(fetcher, db, processor, hooks, config, shutdown, BisectResolver)
                        .await
                {
                    error!(error = %e, "Chain sync pipeline exited with error");
                }
            }
        });

        // Spawn history pruner to prevent unbounded database growth
        let db_path =
            PathBuf::from(args.data_dir.as_deref().unwrap()).join(TRACE_SERVER_DB_FILENAME);
        let pruner_metrics = metrics::ChainSyncMetrics::create();
        task::spawn({
            let db = Arc::clone(db);
            let size_prune_min_retain = args.size_prune_min_retain;
            async move {
                if let Err(e) = history_pruner(
                    db,
                    args.blocks_to_keep,
                    args.pruner_interval_secs,
                    args.db_max_size,
                    size_prune_min_retain,
                    db_path,
                    pruner_metrics,
                )
                .await
                {
                    error!(error = %e, "History pruner exited with error");
                }
            }
        });
    }

    // Inbound admission gate. `None` disables it entirely: no layer is installed and every
    // request executes on arrival, as it did before this existed.
    let admission = (!args.admission_disabled).then(|| {
        AdmissionLimiter::new(
            args.admission_max_concurrent,
            args.admission_max_queue,
            args.admission_heavy_max_concurrent,
        )
    });
    match &admission {
        // Pairing a concurrency cap with a response-size cap is what makes the worst case a
        // number at all, and it is worth an operator seeing it at startup rather than
        // discovering it under load. Both products are logged, because they answer different
        // questions: the heavy one bounds the shapes that can actually reach the response cap,
        // while the overall one is the theoretical ceiling if every admitted request returned
        // a maximal body. Neither covers a tracer's intermediate allocations, which are not
        // bounded by anything here.
        Some(limiter) => info!(
            max_concurrent = limiter.max_concurrent(),
            max_queue = limiter.max_queue(),
            heavy_max_concurrent = limiter.heavy_max_concurrent(),
            max_permit_wait_ms = data_provider.max_permit_wait().as_millis() as u64,
            max_response_size = args.max_response_size,
            max_batch_response_size = args.max_batch_response_size,
            worst_case_heavy_response_bytes =
                limiter.heavy_max_concurrent().saturating_mul(args.max_response_size),
            worst_case_response_bytes =
                limiter.max_concurrent().saturating_mul(args.max_response_size),
            "Admission control enabled"
        ),
        None => warn!(
            "--admission-disabled: this process accepts unbounded concurrent work and has no \
             upper bound on the memory a burst of large traces can pin"
        ),
    }

    let limits = trace_limits(&args);
    let trace_pool = tracing_executor::TracePool::new(trace_max_concurrent(&args), limits)?;
    info!(
        trace_max_concurrent = trace_pool.max_concurrent(),
        trace_timeout_secs = limits.timeout.as_secs(),
        trace_max_call_frames = limits.max_call_frames,
        trace_max_logs = limits.max_logs,
        trace_max_struct_log_bytes = limits.max_struct_log_bytes,
        "Trace execution pool initialized"
    );
    if let Some(limiter) = &admission &&
        limiter.max_concurrent() > trace_pool.max_concurrent() as u64
    {
        warn!(
            admission_max_concurrent = limiter.max_concurrent(),
            trace_max_concurrent = trace_pool.max_concurrent(),
            trace_timeout_secs = limits.timeout.as_secs(),
            "Admission concurrency exceeds trace worker concurrency; admitted requests beyond \
             --trace-max-concurrent wait on the trace pool while holding fetched block data and \
             admission permits up to --trace-timeout-secs"
        );
    }

    // Create RPC context and module
    let ctx = RpcContext::new(
        data_provider,
        chain_config,
        response_cache,
        admission.clone(),
        trace_pool,
        args.max_response_size as usize,
    );

    // Spawn watch dog checker to monitor long-running requests
    let watch_dog = ctx.watch_dog().clone();
    task::spawn(async move {
        watch_dog
            .run_checker(
                std::time::Duration::from_secs(5),  // check interval
                std::time::Duration::from_secs(15), // warn threshold
            )
            .await;
    });

    let module = ctx.into_rpc_module()?;
    assert_admission_covers_module(&module);

    // Start server. One value feeds the framework's cap and the batch layer's assembly cap —
    // `rpc_middleware` requires those two to stay in step — while the per-response check at
    // our own serialization point is the separate, tighter bound that stops a single body
    // from ever being built up twice more.
    let max_response_body_size = u32::try_from(args.max_batch_response_size).unwrap_or_else(|_| {
        warn!(
            requested = args.max_batch_response_size,
            applied = u32::MAX,
            "--max-batch-response-size exceeds the JSON-RPC framework's cap; clamping"
        );
        u32::MAX
    });
    let config = ServerConfig::builder()
        .max_response_body_size(max_response_body_size)
        .max_request_body_size(MAX_REQUEST_BODY_SIZE)
        .build();
    // Order is load-bearing: the batch layer is outermost, so the admission layer below it
    // sees single calls *and* every batch entry. Reversed, an N-entry batch would pass the
    // gate as one unit — which is the traffic shape that has actually taken this server down.
    // `batch_entries_are_individually_gated` fails if these are swapped.
    let rpc_middleware = RpcServiceBuilder::new()
        .layer(rpc_middleware::ConcurrentBatchLayer::new(
            args.batch_item_concurrency as usize,
            max_response_body_size as usize,
        ))
        .option_layer(admission.clone().map(admission::AdmissionLayer::new));
    let server = Server::builder()
        .set_config(config)
        .set_rpc_middleware(rpc_middleware)
        .set_http_middleware(middleware::http_middleware(!args.response_compression_disabled))
        .build(&args.addr)
        .await?;
    let addr = server.local_addr()?;
    let handle = server.start(module);

    // The bound admin address, kept only for the record; the listener itself is owned by its
    // own thread for the process's lifetime (see `admin::spawn`).
    match (admin_bind_addr(&args)?, admission) {
        (Some(admin_addr), Some(limiter)) => {
            admin::spawn(admin_addr, limiter, u64::from(args.batch_item_concurrency))?;
        }
        (Some(_), None) => {
            warn!("--admin-addr is set but --admission-disabled: no limits to serve, skipping");
        }
        (None, _) => warn!(
            "--admin-addr not set: admission limits are fixed for this process's lifetime and \
             can only be changed by restarting"
        ),
    }

    info!(listen_addr = %addr, "Server started");
    handle.stopped().await;

    Ok(())
}

/// Fails fast if a registered method escapes the admission gate's allowlist.
///
/// The allowlist is spelled by name, so a method added later would silently never be gated —
/// the failure mode of an omission here is an unprotected endpoint, discovered under load.
/// `debug_getCacheStatus` is the one deliberate exemption; see `metrics::GATE_EXEMPT_METHODS`.
fn assert_admission_covers_module(module: &jsonrpsee::server::RpcModule<()>) {
    if let Some(name) = unregistered_method(module.method_names()) {
        panic!(
            "method {name} is registered on the RPC module but absent from \
             metrics::ALL_METHODS, so admission control lets it through ungated and its \
             metrics collapse onto the `unknown` label; add it there"
        );
    }
}

/// The first method registered on the module that `metrics` does not know about, if any.
///
/// Gating is derived — everything in `metrics::ALL_METHODS` is gated unless it is in
/// `metrics::GATE_EXEMPT_METHODS` — so a registered method can no longer be *accidentally*
/// ungated by omission from a second list. What can still happen is registering a method the
/// metrics registry has never heard of, which both bypasses the gate and collapses its metrics
/// onto `unknown`. That is the one condition worth failing startup over.
fn unregistered_method<'a>(mut names: impl Iterator<Item = &'a str>) -> Option<&'a str> {
    names.find(|name| !metrics::is_registered(name))
}

/// Initializes the validator database if data_dir is provided.
/// Returns the database if configured, None otherwise.
/// Note: Chain tracker is spawned separately in main() to allow passing the response cache
/// callback.
#[instrument(skip_all, name = "init_db")]
async fn init_validator_db(
    args: &Args,
    rpc_client: &Arc<RpcClient>,
) -> Result<Option<Arc<ServerDB>>> {
    let Some(data_dir) = &args.data_dir else {
        debug!("Running in stateless mode, no local database");
        return Ok(None);
    };

    debug!(data_dir = %data_dir, "Initializing local database");
    let work_dir = PathBuf::from(data_dir);
    std::fs::create_dir_all(&work_dir)
        .map_err(|e| eyre::eyre!("Failed to create data dir {}: {e}", work_dir.display()))?;
    let db = Arc::new(ServerDB::new(work_dir.join(TRACE_SERVER_DB_FILENAME))?);

    // Check if we already have a local tip
    if db.get_local_tip()?.is_some() {
        debug!("Continuing from existing canonical chain");
        return Ok(Some(db));
    }

    // No local tip - need to initialize anchor block
    // Use explicit start_block if provided, otherwise fetch latest.
    //
    // `get_header` retries transient failures forever at the RPC layer; the binary stays
    // stuck here until the endpoint is reachable — a permanent misconfiguration surfaces via
    // the "no forward progress" signal rather than a bounded-retry error.
    let header = if let Some(start_block_str) = &args.start_block {
        debug!(start_block = %start_block_str, "Initializing from specified start block");
        let block_hash: BlockHash = start_block_str.parse()?;
        rpc_client.get_header(BlockId::Hash(block_hash.into()), false).await
    } else {
        info!("No local tip found, fetching latest block as anchor");
        rpc_client.get_header(BlockId::latest(), false).await
    };

    let anchor = BlockMeta::try_from_header(&header)
        .ok_or_else(|| eyre::eyre!("Block {} is missing withdrawals_root", header.hash))?;
    ChainStore::reset_to_anchor(&*db, &anchor)
        .map_err(|e| eyre::eyre!("Failed to reset anchor: {}", e))?;

    info!(
        block_hash = %header.hash,
        block_number = header.number,
        "Anchor block initialized"
    );

    Ok(Some(db))
}

/// Upper bound on the startup `eth_chainId` verification timeout so an extreme
/// `--rpc-per-attempt-timeout-ms` or huge `--rpc-endpoint` list cannot turn startup into an
/// unbounded wait. `get_chain_id_with_deadline` uses `AttemptCap::ReserveHalf`, so even when this
/// ceiling clamps the budget below `endpoints * per_attempt_timeout`, a stalled primary still
/// rotates to healthy backups.
const MAX_STARTUP_CHAIN_ID_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(300);

/// Computes the total startup deadline budget for verifying `eth_chainId` against
/// `--rpc-endpoint`.
///
/// Scales `per_attempt_timeout` by the number of configured data endpoints so every endpoint gets
/// a full attempt window (preventing a TCP-stalled primary from consuming 100% of the deadline),
/// floors at `min_timeout` (normally `--block-fetch-timeout`) so lowering
/// `--rpc-per-attempt-timeout-ms` keeps cross-round retry tolerance, and caps at
/// [`MAX_STARTUP_CHAIN_ID_TIMEOUT`].
fn startup_chain_id_timeout(
    per_attempt_timeout: std::time::Duration,
    endpoint_count: usize,
    min_timeout: std::time::Duration,
) -> std::time::Duration {
    let count = u32::try_from(endpoint_count.max(1)).unwrap_or(u32::MAX);
    per_attempt_timeout.saturating_mul(count).max(min_timeout).min(MAX_STARTUP_CHAIN_ID_TIMEOUT)
}

/// Loads the chain configuration from `--genesis-file` (or compiled-in MegaETH mainnet when
/// omitted) and verifies its `chain_id` against `eth_chainId` on `--rpc-endpoint`.
#[instrument(skip_all, name = "load_chain_config")]
async fn load_and_verify_chain_config(
    genesis_file: Option<&str>,
    rpc_client: &RpcClient,
    timeout: std::time::Duration,
) -> Result<Arc<ChainConfig>> {
    let chain_config = if let Some(genesis_path) = genesis_file {
        info!(genesis_file = %genesis_path, "Loading genesis from file");
        load_chain_config_from_file(genesis_path)?
    } else {
        let config = ChainConfig::mainnet();
        warn!(
            chain_id = config.chain_id,
            "--genesis-file omitted; falling back to compiled-in MegaETH mainnet chain config \
             (future hardforks will not be picked up without --genesis-file)"
        );
        config
    };

    let deadline = tracing_executor::safe_deadline(std::time::Instant::now(), timeout);
    let remote_chain_id = rpc_client
        .get_chain_id_with_deadline(Some(deadline))
        .await
        .map_err(|e| eyre::eyre!("Failed to query eth_chainId from --rpc-endpoint: {e}"))?;

    if remote_chain_id != chain_config.chain_id {
        let source = match genesis_file {
            Some(path) => format!("--genesis-file {path}"),
            None => "compiled-in mainnet fallback".into(),
        };
        return Err(eyre::eyre!(
            "Chain ID mismatch: --rpc-endpoint returned chain_id={remote_chain_id}, but \
             configured chain config ({source}) has chain_id={}; pass the matching \
             --genesis-file for the target network",
            chain_config.chain_id
        ));
    }

    info!(chain_id = chain_config.chain_id, "Verified remote eth_chainId matches chain config");
    Ok(Arc::new(chain_config))
}

/// Background task that periodically prunes old block bodies to prevent unbounded database
/// growth. Runs [`run_prune_cycle`] every `interval_secs`.
#[instrument(skip_all, name = "history_pruner")]
async fn history_pruner(
    db: Arc<ServerDB>,
    blocks_to_keep: u64,
    interval_secs: u64,
    db_max_size: u64,
    size_prune_min_retain: u64,
    db_path: PathBuf,
    chain_sync_metrics: metrics::ChainSyncMetrics,
) -> Result<()> {
    let interval = std::time::Duration::from_secs(interval_secs);
    info!(
        blocks_to_keep = blocks_to_keep,
        interval_secs = interval_secs,
        db_max_size = db_max_size,
        size_prune_min_retain = size_prune_min_retain,
        "Starting history pruner"
    );

    loop {
        run_prune_cycle(
            &db,
            blocks_to_keep,
            db_max_size,
            size_prune_min_retain,
            &db_path,
            &chain_sync_metrics,
        );
        tokio::time::sleep(interval).await;
    }
}

/// One pruning pass: count-based pruning, then size-based pruning down to the
/// min-retain floor, then DB gauge updates.
fn run_prune_cycle(
    db: &ServerDB,
    blocks_to_keep: u64,
    db_max_size: u64,
    size_prune_min_retain: u64,
    db_path: &Path,
    chain_sync_metrics: &metrics::ChainSyncMetrics,
) {
    /// Number of extra blocks to prune per iteration when DB file is over size limit.
    const SIZE_PRUNE_BATCH: u64 = 100;

    let Ok(Some(tip)) = db.get_canonical_tip() else {
        return;
    };
    let current_tip = tip.block_number;
    let mut prune_before = current_tip.saturating_sub(blocks_to_keep);
    match db.prune_history(prune_before) {
        Ok(blocks_pruned) if blocks_pruned > 0 => {
            debug!(
                blocks_pruned = blocks_pruned,
                prune_before = prune_before,
                "Pruned old blocks from database"
            );
        }
        Err(e) => warn!(error = %e, "Failed to prune old block data"),
        _ => {}
    }

    // Size-based pruning: keep removing bodies until the DB file is under the limit or the
    // minimum-retention floor is reached. redb files never shrink on their own, so a file
    // that stays over the limit forever must not be allowed to eat every stored body.
    if db_max_size > 0 {
        let retain_floor = current_tip.saturating_sub(size_prune_min_retain);
        loop {
            let file_size = match std::fs::metadata(db_path) {
                Ok(m) => m.len(),
                Err(e) => {
                    warn!(error = %e, "Failed to read DB file size");
                    break;
                }
            };

            if file_size <= db_max_size {
                break;
            }

            prune_before = prune_before.saturating_add(SIZE_PRUNE_BATCH);
            if prune_before >= retain_floor {
                info!(
                    file_size = file_size,
                    db_max_size = db_max_size,
                    retain_floor = retain_floor,
                    "DB over size limit but at the minimum body-retention floor; not \
                     pruning further"
                );
                break;
            }

            info!(
                file_size = file_size,
                db_max_size = db_max_size,
                prune_before = prune_before,
                "DB over size limit, pruning additional blocks"
            );

            match db.prune_history(prune_before) {
                Ok(blocks_pruned) if blocks_pruned > 0 => {
                    debug!(
                        blocks_pruned = blocks_pruned,
                        prune_before = prune_before,
                        "Size-based prune completed"
                    );
                }
                Ok(_) => break, // No more blocks to prune
                Err(e) => {
                    warn!(error = %e, "Failed to prune during size-based pruning");
                    break;
                }
            }
        }
    }

    // DB gauges: `db_earliest_block` is the canonical window's start and
    // `db_body_earliest_block` the body-retention edge; pruning moves both together, but
    // they can diverge transiently (e.g. right after a stale reset, when the fresh
    // anchor row has no stored body and pre-reset bodies still await pruning).
    let earliest = db.get_earliest().ok().flatten().map(|(n, _)| n).unwrap_or(0);
    chain_sync_metrics.set_db_block_range(earliest, current_tip);
    if let Ok(Some(body_earliest)) = db.get_earliest_block_record() {
        chain_sync_metrics.set_db_body_earliest_block(body_earliest);
    }
    if let Ok(m) = std::fs::metadata(db_path) {
        chain_sync_metrics.set_db_size(m.len());
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Background purge threads are what return a burst's freed pages from arenas that then go
    /// quiet, and nothing else would notice the `background_threads` feature going missing.
    /// Linux only, like the feature. Reads the compiled-in default the feature sets rather than
    /// the live setting, which the documented `MALLOC_CONF=background_thread:false` overrides.
    #[cfg(target_os = "linux")]
    #[test]
    fn jemalloc_purges_in_the_background() {
        let conf = jemalloc_str(tikv_jemalloc_ctl::config::malloc_conf::read().unwrap());
        // jemalloc applies options left to right, so the last setting is the one in force.
        let mut default = conf.split(',').filter_map(|opt| opt.strip_prefix("background_thread:"));
        assert_eq!(default.next_back(), Some("true"), "compiled-in malloc_conf: {conf:?}");
    }

    /// The admission allowlist is spelled by name, so a method added later would silently
    /// never be gated — an unprotected endpoint, discovered under load.
    #[test]
    fn every_registered_method_is_known_to_metrics() {
        let registered: Vec<&str> = metrics::ALL_METHODS
            .iter()
            .copied()
            .chain(metrics::TIMED_METHOD_ALIASES.iter().map(|(alias, _)| *alias))
            .collect();
        assert_eq!(unregistered_method(registered.iter().copied()), None);

        assert_eq!(
            unregistered_method(["debug_traceBlockByNumber", "debug_newThing"].into_iter()),
            Some("debug_newThing"),
            "a method metrics has never heard of must be reported, not silently ungated"
        );

        // Gating is derived, so the exemption is spelled once and both spellings resolve alike.
        assert!(metrics::is_gated(metrics::METHOD_DEBUG_TRACE_BLOCK_BY_NUMBER));
        for name in
            [metrics::METHOD_DEBUG_GET_CACHE_STATUS, metrics::TIMED_METHOD_DEBUG_GET_CACHE_STATUS]
        {
            assert!(!metrics::is_gated(metrics::method_label(name)), "{name} stays exempt");
        }
    }

    /// Size-based pruning stops at the min-retain floor: with a DB file permanently over
    /// `db_max_size` (redb files never shrink), bodies within `tip - size_prune_min_retain`
    /// survive every cycle instead of being pruned to nothing.
    #[test]
    fn run_prune_cycle_respects_min_retain_floor() {
        let dir = tempfile::tempdir().unwrap();
        let db_path = dir.path().join(TRACE_SERVER_DB_FILENAME);
        let db = ServerDB::new(&db_path).unwrap();

        use crate::server_db::test_support::{empty_light_witness, make_test_block};

        let block_hash = |n: u64| BlockHash::from(alloy_primitives::U256::from(n).to_be_bytes());
        let blocks: Vec<_> = (1..=500u64)
            .map(|n| (make_test_block(n, block_hash(n)), empty_light_witness()))
            .collect();
        let pairs: Vec<_> = blocks.iter().map(|(b, w)| (b, w)).collect();
        db.store_block_data(&pairs).unwrap();
        let metas: Vec<BlockMeta> = (1..=500u64)
            .map(|n| BlockMeta {
                block_number: n,
                block_hash: block_hash(n),
                post_state_root: Default::default(),
                post_withdrawals_root: Default::default(),
            })
            .collect();
        ChainStore::advance_chain(&db, &metas).unwrap();

        // db_max_size = 1 byte: permanently over the limit. blocks_to_keep exceeds the
        // chain length, so only size-based pruning can remove anything.
        let metrics = metrics::ChainSyncMetrics::create();
        run_prune_cycle(&db, 1_000, 1, 250, &db_path, &metrics);

        // The contract: bodies at or above tip - min_retain = 250 always survive.
        for n in [250u64, 300, 500] {
            assert!(db.get_block_and_witness(block_hash(n)).is_ok(), "body {n} must survive");
        }
        // Pruning did happen below the floor, chain rows included; the retained window
        // still answers.
        assert!(db.get_block_and_witness(block_hash(1)).is_err(), "body 1 must be pruned");
        for n in [1u64, 100] {
            assert_eq!(ChainStore::get_block_hash(&db, n).unwrap(), None, "chain row {n}");
        }
        for n in [250u64, 500] {
            assert!(ChainStore::get_block_hash(&db, n).unwrap().is_some(), "window row {n}");
        }
    }

    /// Startup must fail fast when the upstream `--rpc-endpoint` reports a chain ID that
    /// disagrees with the configured chain config — whether `--genesis-file` was omitted
    /// (compiled-in mainnet `4326` fallback) or pointed at a different network's genesis.
    #[tokio::test]
    async fn load_and_verify_chain_config_fails_on_chain_id_mismatch() {
        let (_handle, url) = stateless_test_utils::mock_rpc::serve((), |m| {
            m.register_method("eth_chainId", |_, _, _| {
                Ok::<_, jsonrpsee::types::ErrorObjectOwned>("0x18c7")
            })
            .unwrap();
        })
        .await;
        let rpc_client = RpcClient::new(&[&url], &[&url]).unwrap();

        // Omitting `--genesis-file` defaults to mainnet (4326) and must fail against 6343.
        let err =
            load_and_verify_chain_config(None, &rpc_client, std::time::Duration::from_secs(5))
                .await
                .expect_err("mainnet fallback (4326) must fail when RPC reports 6343");
        let msg = err.to_string();
        assert!(msg.contains("6343") && msg.contains("4326"), "unexpected error message: {msg}");

        // Explicit synthetic genesis (6342) must also fail against 6343.
        let synthetic_genesis = stateless_test_utils::fixtures::TestFixtures::synthetic_shared()
            .data_dir
            .join("genesis.json");
        let err = load_and_verify_chain_config(
            Some(synthetic_genesis.to_str().unwrap()),
            &rpc_client,
            std::time::Duration::from_secs(5),
        )
        .await
        .expect_err("synthetic genesis (6342) must fail when RPC reports 6343");
        let msg = err.to_string();
        assert!(msg.contains("6343") && msg.contains("6342"), "unexpected error message: {msg}");
    }

    #[tokio::test]
    async fn load_and_verify_chain_config_succeeds_when_chain_id_matches() {
        let (_mainnet_handle, mainnet_url) = stateless_test_utils::mock_rpc::serve((), |m| {
            m.register_method("eth_chainId", |_, _, _| {
                Ok::<_, jsonrpsee::types::ErrorObjectOwned>("0x10e6")
            })
            .unwrap();
        })
        .await;
        let mainnet_client = RpcClient::new(&[&mainnet_url], &[&mainnet_url]).unwrap();
        let cfg =
            load_and_verify_chain_config(None, &mainnet_client, std::time::Duration::from_secs(5))
                .await
                .expect("mainnet fallback (4326) should succeed when RPC reports 4326");
        assert_eq!(cfg.chain_id, 4326);

        let (_synth_handle, synth_url) = stateless_test_utils::mock_rpc::serve((), |m| {
            m.register_method("eth_chainId", |_, _, _| {
                Ok::<_, jsonrpsee::types::ErrorObjectOwned>("0x18c6")
            })
            .unwrap();
        })
        .await;
        let synth_client = RpcClient::new(&[&synth_url], &[&synth_url]).unwrap();
        let synthetic_genesis = stateless_test_utils::fixtures::TestFixtures::synthetic_shared()
            .data_dir
            .join("genesis.json");
        let cfg = load_and_verify_chain_config(
            Some(synthetic_genesis.to_str().unwrap()),
            &synth_client,
            std::time::Duration::from_secs(5),
        )
        .await
        .expect("synthetic genesis (6342) should succeed when RPC reports 6342");
        assert_eq!(cfg.chain_id, 6342);
    }

    #[test]
    fn startup_chain_id_timeout_scales_with_endpoints_and_bounds() {
        use std::time::Duration;

        let default_min = Duration::from_secs(13);
        // Single endpoint uses its full attempt window (above min_timeout).
        assert_eq!(
            startup_chain_id_timeout(Duration::from_secs(20), 1, default_min),
            Duration::from_secs(20),
        );
        // Multi-endpoint HA scales to give every endpoint a full attempt window.
        assert_eq!(
            startup_chain_id_timeout(Duration::from_secs(20), 3, default_min),
            Duration::from_secs(60),
        );
        // Lowered per-attempt timeout still retains min_timeout for cross-round retries.
        assert_eq!(
            startup_chain_id_timeout(Duration::from_millis(500), 2, default_min),
            default_min,
        );
        // Zero count is clamped to 1; huge counts/durations saturate and cap cleanly.
        assert_eq!(
            startup_chain_id_timeout(Duration::from_secs(20), 0, Duration::ZERO),
            Duration::from_secs(20),
        );
        assert_eq!(
            startup_chain_id_timeout(Duration::from_secs(20), 100, default_min),
            MAX_STARTUP_CHAIN_ID_TIMEOUT,
        );
        assert_eq!(
            startup_chain_id_timeout(Duration::MAX, usize::MAX, default_min),
            MAX_STARTUP_CHAIN_ID_TIMEOUT,
        );
    }

    /// With `[stalled_primary, healthy_backup]`, startup `eth_chainId` verification must fail
    /// over past the TCP-stalled primary to the healthy backup rather than exhausting its
    /// deadline on endpoint 0.
    #[tokio::test]
    async fn load_and_verify_chain_config_fails_over_from_stalled_primary_to_backup() {
        use std::{
            sync::atomic::{AtomicUsize, Ordering},
            time::Duration,
        };

        // Primary accepts TCP connections but never replies (simulating an HTTP stall).
        let stalled_listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let stalled_url = format!("http://{}/", stalled_listener.local_addr().unwrap());
        let _stalled_listener = stalled_listener;

        let backup_hits = Arc::new(AtomicUsize::new(0));
        let hits = Arc::clone(&backup_hits);
        let (_backup_handle, backup_url) = stateless_test_utils::mock_rpc::serve(hits, |m| {
            m.register_method("eth_chainId", |_, ctx, _| {
                ctx.fetch_add(1, Ordering::Relaxed);
                Ok::<_, jsonrpsee::types::ErrorObjectOwned>("0x10e6")
            })
            .unwrap();
        })
        .await;

        let per_attempt = Duration::from_millis(200);
        let rpc_config =
            RpcClientConfig { per_attempt_timeout: per_attempt, ..RpcClientConfig::trace_server() };
        let data_apis = [stalled_url.as_str(), backup_url.as_str()];
        let rpc_client =
            RpcClient::new_with_config(&data_apis, &[backup_url.as_str()], rpc_config, None)
                .unwrap();

        let timeout = startup_chain_id_timeout(per_attempt, data_apis.len(), Duration::ZERO);
        let cfg = load_and_verify_chain_config(None, &rpc_client, timeout)
            .await
            .expect("startup eth_chainId must fail over past stalled primary to healthy backup");
        assert_eq!(cfg.chain_id, 4326);
        assert_eq!(
            backup_hits.load(Ordering::Relaxed),
            1,
            "backup endpoint must serve eth_chainId"
        );
    }
}
