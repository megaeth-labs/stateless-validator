//! Command-line arguments, defaults, and startup flag validation for `debug-trace-server`.

use std::net::SocketAddr;

use clap::Parser;
use eyre::Result;
use stateless_common::{
    R2Config, R2CountFlag, R2Flag, R2Flags, R2TuningFlag, RedactedSecret, logging::LogArgs,
    validate_r2_flags,
};

use crate::{
    block_data_cache::DEFAULT_BLOCK_DATA_CACHE_MAX_BYTES,
    data_provider, metrics,
    response_cache::DEFAULT_RESPONSE_CACHE_ESTIMATED_ITEMS,
    rpc::{admission, middleware as rpc_middleware},
    tracing_executor::{
        DEFAULT_TRACE_MAX_CALL_FRAMES, DEFAULT_TRACE_MAX_LOGS, DEFAULT_TRACE_MAX_STRUCT_LOG_BYTES,
        DEFAULT_TRACE_TIMEOUT_SECS, MAX_TRACE_CONCURRENT, MAX_TRACE_TIMEOUT_SECS, TraceLimits,
        clamp_trace_max_concurrent, default_trace_max_concurrent,
    },
};

/// Command line arguments for the debug-trace-server.
#[derive(Parser, Debug)]
#[clap(name = "debug-trace-server", version, about = "Debug/Trace RPC Server")]
// Every `--r2-*` coherence rule is enforced after parsing, by
// `stateless_common::validate_r2_flags`, rather than through clap attributes: both binaries then
// give the same verdict in the same words, and a blank env line — which clap reads as
// *presence* — is diagnosed as the empty value it is instead of as a phantom conflict.
pub(crate) struct Args {
    /// RPC server listen address.
    #[clap(long, env = "DEBUG_TRACE_SERVER_ADDR", default_value = "0.0.0.0:8545")]
    pub(crate) addr: String,

    /// One or more upstream RPC endpoint URLs for fetching blockchain data (tried in order).
    /// Accepts repeated flags (`--rpc-endpoint a --rpc-endpoint b`) or a comma-separated
    /// list (`--rpc-endpoint a,b`, also via the env var).
    #[clap(
        long,
        env = "DEBUG_TRACE_SERVER_RPC_ENDPOINT",
        required = true,
        value_delimiter = ',',
        action = clap::ArgAction::Append,
    )]
    pub(crate) rpc_endpoint: Vec<String>,

    /// One or more durable witness endpoint URLs for fetching witness data (tried in order).
    /// Accepts repeated flags (`--witness-endpoint a --witness-endpoint b`) or a comma-separated
    /// list (`--witness-endpoint a,b`, also via the env var). No endpoint here is ever special
    /// by position; declare the internal generator via `--witness-generator-endpoint`.
    #[clap(
        long,
        env = "DEBUG_TRACE_SERVER_WITNESS_ENDPOINT",
        required_unless_present = "witness_generator_endpoint",
        value_delimiter = ',',
        action = clap::ArgAction::Append,
    )]
    pub(crate) witness_endpoint: Vec<String>,

    /// The internal witness generator endpoint. It is probed first for recent blocks and
    /// skipped for historical ones (it only retains about `--witness-local-window` blocks),
    /// while `--witness-endpoint` lists the durable fallbacks (optional when this flag is
    /// set — generator-only works like any single-endpoint config, without routing). When
    /// absent, historical routing is disabled and every witness endpoint is plain failover.
    #[clap(long, env = "DEBUG_TRACE_SERVER_WITNESS_GENERATOR_ENDPOINT")]
    pub(crate) witness_generator_endpoint: Option<String>,

    /// Enable Prometheus metrics exporter.
    #[clap(long, env = "DEBUG_TRACE_SERVER_METRICS_ENABLED")]
    pub(crate) metrics_enabled: bool,

    /// Port for Prometheus metrics HTTP endpoint.
    #[clap(
        long,
        env = "DEBUG_TRACE_SERVER_METRICS_PORT",
        default_value_t = metrics::DEFAULT_METRICS_PORT
    )]
    pub(crate) metrics_port: u16,

    /// Path to genesis JSON file.
    #[clap(long, env = "DEBUG_TRACE_SERVER_GENESIS_FILE")]
    pub(crate) genesis_file: Option<String>,

    /// Data directory path for local database and chain sync.
    #[clap(long, env = "DEBUG_TRACE_SERVER_DATA_DIR")]
    pub(crate) data_dir: Option<String>,

    /// Trusted starting block hash for chain initialization.
    #[clap(long, env = "DEBUG_TRACE_SERVER_START_BLOCK")]
    pub(crate) start_block: Option<String>,

    /// Witness fetch timeout in seconds. No single witness-chain attempt may run longer
    /// than half of what the stage has left when the chain starts, so one stalled endpoint
    /// can never consume the whole stage and starve the retry rotation.
    #[clap(
        long,
        env = "DEBUG_TRACE_SERVER_WITNESS_TIMEOUT",
        default_value_t = data_provider::DEFAULT_WITNESS_TIMEOUT_SECS
    )]
    pub(crate) witness_timeout: u64,

    /// Total block-fetch timeout in seconds (header + witness + block + contracts).
    /// Bounds `RpcClient`'s unbounded retry loop so deterministic upstream errors
    /// (e.g. requesting a nonexistent block) surface instead of hanging the client.
    #[clap(
        long,
        env = "DEBUG_TRACE_SERVER_BLOCK_FETCH_TIMEOUT_SECS",
        default_value_t = data_provider::DEFAULT_BLOCK_FETCH_TIMEOUT_SECS
    )]
    pub(crate) block_fetch_timeout: u64,

    /// Maximum memory for response cache (e.g., "1GB", "512MB", "1024").
    #[clap(
        long,
        env = "DEBUG_TRACE_SERVER_RESPONSE_CACHE_MAX_SIZE",
        default_value = "1GB",
        value_parser = parse_size,
    )]
    pub(crate) response_cache_max_size: u64,

    /// Disable the HTTP response cache entirely (every trace response is recomputed).
    #[clap(long, env = "DEBUG_TRACE_SERVER_RESPONSE_CACHE_DISABLED")]
    pub(crate) response_cache_disabled: bool,

    /// Disable gzip/zstd response compression (normally negotiated per request via the
    /// client's `Accept-Encoding` header; clients that do not opt in always get
    /// identity bodies either way).
    #[clap(long, env = "DEBUG_TRACE_SERVER_RESPONSE_COMPRESSION_DISABLED")]
    pub(crate) response_compression_disabled: bool,

    /// Maximum entries of one inbound JSON-RPC batch request executed concurrently.
    /// Each entry goes through the regular per-request pipeline either way; the bound
    /// only stops a single huge batch from monopolizing downstream resources. Set to 1
    /// for strictly sequential batch execution.
    #[clap(
        long,
        env = "DEBUG_TRACE_SERVER_BATCH_ITEM_CONCURRENCY",
        default_value_t = rpc_middleware::DEFAULT_BATCH_ITEM_CONCURRENCY,
        value_parser = clap::value_parser!(u32).range(1..),
    )]
    pub(crate) batch_item_concurrency: u32,

    /// Requests that may be fetching and replaying a block at once.
    ///
    /// This is the process's real work budget: every other concurrency knob here caps what
    /// we ask of someone else. Sizing is not a core count — only about 2% of a trace
    /// request is CPU, the rest is waiting on the upstream node and R2 — so derive it from
    /// measured service time instead: `throughput x mean_handler_seconds`. The default sits
    /// just above the highest occupancy this server has been measured serving cleanly, so it
    /// bounds a previously unbounded process without throttling a known-good workload.
    ///
    /// A response-cache hit never takes one of these.
    #[clap(
        long,
        env = "DEBUG_TRACE_SERVER_ADMISSION_MAX_CONCURRENT",
        default_value_t = DEFAULT_ADMISSION_MAX_CONCURRENT,
        value_parser = clap::value_parser!(u64).range(1..),
    )]
    pub(crate) admission_max_concurrent: u64,

    /// Requests that may wait for an execution permit on top of those holding one.
    ///
    /// A latency knob, not a memory one: queue depth divided by the service rate is how long
    /// a request waits, so `queue = rate x acceptable_wait`. At 1000 blocks/s a 1000-deep
    /// queue is one second of waiting. `0` means execute-or-shed with no waiting at all.
    /// Beyond `max_concurrent + max_queue` admitted requests, arrivals are refused
    /// immediately with `-32013` rather than queued indefinitely.
    #[clap(
        long,
        env = "DEBUG_TRACE_SERVER_ADMISSION_MAX_QUEUE",
        default_value_t = DEFAULT_ADMISSION_MAX_QUEUE,
    )]
    pub(crate) admission_max_queue: u64,

    /// Requests running a memory-hungry tracer that may execute at once, on top of needing
    /// an ordinary execution permit.
    ///
    /// `prestateTracer`, JS tracers, `muxTracer` and struct-logger requests with non-default
    /// flags can each produce hundreds of megabytes from one large block — a single such
    /// response has been measured at over 900 MB. This sub-cap, multiplied by
    /// `--max-response-size`, is what makes the process's worst-case resident set a number
    /// an operator can compute; size it from available memory, not from throughput.
    #[clap(
        long,
        env = "DEBUG_TRACE_SERVER_ADMISSION_HEAVY_MAX_CONCURRENT",
        default_value_t = DEFAULT_ADMISSION_HEAVY_MAX_CONCURRENT,
        value_parser = clap::value_parser!(u64).range(1..),
    )]
    pub(crate) admission_heavy_max_concurrent: u64,

    /// Disables inbound admission control entirely (kill switch).
    ///
    /// Restores the pre-gate behaviour: every request executes immediately and the process
    /// accepts unbounded concurrent work.
    #[clap(long, env = "DEBUG_TRACE_SERVER_ADMISSION_DISABLED")]
    pub(crate) admission_disabled: bool,

    /// Maximum serialized size of a single RPC response body.
    ///
    /// Checked where this server serializes the reply, so an over-limit body is discarded
    /// before it can be copied again into the JSON-RPC envelope and, for a batch, retained
    /// there until every entry finishes — that accumulation, not any single response, is what
    /// has previously exhausted memory on this server. Over-limit responses are answered with
    /// an error and counted on `debug_trace_response_oversized_total`.
    #[clap(
        long,
        env = "DEBUG_TRACE_SERVER_MAX_RESPONSE_SIZE",
        default_value = "256MB",
        value_parser = parse_size,
    )]
    pub(crate) max_response_size: u64,

    /// Maximum assembled size of one JSON-RPC batch response.
    ///
    /// A different bound from `--max-response-size`, because it bounds a different thing: the
    /// batch builder retains every completed entry's body until the whole batch finishes, so a
    /// batch's memory is the *sum* of its entries, not the largest of them. Left unbounded
    /// this is the dominant term — entries are capped individually while their accumulation is
    /// not, and a batch's entry count is limited only by the request body size. A batch that
    /// exceeds this is answered with a single oversized-response error.
    #[clap(
        long,
        env = "DEBUG_TRACE_SERVER_MAX_BATCH_RESPONSE_SIZE",
        default_value = "1GB",
        value_parser = parse_size,
    )]
    pub(crate) max_batch_response_size: u64,

    /// Maximum concurrent blocking EVM trace executions on the dedicated trace worker pool.
    /// Defaults to the host's available CPU parallelism (capped at 4096).
    #[clap(
        long,
        env = "DEBUG_TRACE_SERVER_TRACE_MAX_CONCURRENT",
        value_parser = clap::value_parser!(u64).range(1..=MAX_TRACE_CONCURRENT),
    )]
    pub(crate) trace_max_concurrent: Option<u64>,

    /// Per-request wall-clock timeout for EVM trace execution in seconds (measured from request
    /// start, including block fetch and trace worker queue wait; capped at 86400).
    #[clap(
        long,
        env = "DEBUG_TRACE_SERVER_TRACE_TIMEOUT_SECS",
        default_value_t = DEFAULT_TRACE_TIMEOUT_SECS,
        value_parser = clap::value_parser!(u64).range(1..=MAX_TRACE_TIMEOUT_SECS),
    )]
    pub(crate) trace_timeout_secs: u64,

    /// Maximum call/create frames recorded per transaction.
    #[clap(
        long,
        env = "DEBUG_TRACE_SERVER_TRACE_MAX_CALL_FRAMES",
        default_value_t = DEFAULT_TRACE_MAX_CALL_FRAMES,
        value_parser = clap::value_parser!(u64).range(1..),
    )]
    pub(crate) trace_max_call_frames: u64,

    /// Maximum EVM log entries recorded per transaction.
    #[clap(
        long,
        env = "DEBUG_TRACE_SERVER_TRACE_MAX_LOGS",
        default_value_t = DEFAULT_TRACE_MAX_LOGS,
        value_parser = clap::value_parser!(u64).range(1..),
    )]
    pub(crate) trace_max_logs: u64,

    /// Maximum lower-bound compact-JSON bytes recorded by the default struct logger per request
    /// (e.g., "64MB"). Clamped to `--max-response-size` at runtime.
    #[clap(
        long,
        env = "DEBUG_TRACE_SERVER_TRACE_MAX_STRUCT_LOG_BYTES",
        default_value_t = DEFAULT_TRACE_MAX_STRUCT_LOG_BYTES,
        value_parser = parse_size,
    )]
    pub(crate) trace_max_struct_log_bytes: u64,

    /// Address of the loopback-only admin RPC listener (e.g. `127.0.0.1:8546`).
    ///
    /// Serves `admin_getConcurrencyLimit` / `admin_setConcurrencyLimit`, which retune the
    /// admission gate without a restart. Omitted, no admin listener runs and the limits are
    /// fixed for the process's lifetime. This port has no authentication and its setters can
    /// throttle request serving, so a non-loopback bind is refused at startup; reach it
    /// through a port-forward or a sidecar.
    #[clap(long, env = "DEBUG_TRACE_SERVER_ADMIN_ADDR")]
    pub(crate) admin_addr: Option<String>,

    /// Estimated number of items in response cache (for initial capacity). Must be at
    /// least 1 — disable the cache with `--response-cache-disabled`, not with 0.
    #[clap(
        long,
        env = "DEBUG_TRACE_SERVER_RESPONSE_CACHE_ESTIMATED_ITEMS",
        default_value_t = DEFAULT_RESPONSE_CACHE_ESTIMATED_ITEMS as u64,
        value_parser = clap::value_parser!(u64).range(1..),
    )]
    pub(crate) response_cache_estimated_items: u64,

    /// Maximum entries in the in-memory canonical-hash memo (number → hash for
    /// depth-final heights below the sync window). Roughly 80 bytes per entry when full;
    /// it fills lazily, so a generous cap costs nothing until a deep historical scan
    /// actually uses it.
    #[clap(
        long,
        env = "DEBUG_TRACE_SERVER_CANONICAL_HASH_MEMO_CAPACITY",
        default_value_t = data_provider::DEFAULT_CANONICAL_HASH_MEMO_CAPACITY,
        value_parser = clap::value_parser!(u64).range(1..),
    )]
    pub(crate) canonical_hash_memo_capacity: u64,

    /// Maximum memory for the in-memory block-data cache (e.g., "1GB", "512MB"; default 1GB).
    /// Set to "0" to disable. Blocks heavier than a cache shard's budget are never
    /// admitted, so very large blocks bypass the cache instead of thrashing it.
    #[clap(
        long,
        env = "DEBUG_TRACE_SERVER_BLOCK_DATA_CACHE_MAX_SIZE",
        default_value_t = DEFAULT_BLOCK_DATA_CACHE_MAX_BYTES,
        value_parser = parse_size,
    )]
    pub(crate) block_data_cache_max_size: u64,

    /// Number of recent blocks to retain in database (older blocks are pruned).
    #[clap(
        long,
        env = "DEBUG_TRACE_SERVER_BLOCKS_TO_KEEP",
        default_value_t = DEFAULT_BLOCKS_TO_KEEP
    )]
    pub(crate) blocks_to_keep: u64,

    /// Maximum database file size before additional pruning triggers (e.g., "10GB", "512MB").
    /// Set to "0" to disable size-based pruning (only block-count pruning applies).
    #[clap(
        long,
        env = "DEBUG_TRACE_SERVER_DB_MAX_SIZE",
        default_value = "0",
        value_parser = parse_size,
    )]
    pub(crate) db_max_size: u64,

    /// Interval between database pruning cycles in seconds.
    #[clap(
        long,
        env = "DEBUG_TRACE_SERVER_PRUNER_INTERVAL_SECS",
        default_value_t = DEFAULT_PRUNER_INTERVAL_SECS
    )]
    pub(crate) pruner_interval_secs: u64,

    /// Size-based pruning never removes block bodies above `tip - this`: a floor of recent
    /// bodies that stays resident even when the DB file remains over `--db-max-size`
    /// (redb files never shrink, so a permanently-over-limit file must not consume the
    /// whole body retention).
    #[clap(
        long,
        env = "DEBUG_TRACE_SERVER_SIZE_PRUNE_MIN_RETAIN",
        default_value_t = DEFAULT_SIZE_PRUNE_MIN_RETAIN
    )]
    pub(crate) size_prune_min_retain: u64,

    /// Maximum concurrent in-flight data-endpoint requests (blocks, headers, code, tx).
    /// Omit for unlimited.
    #[clap(long, env = "DEBUG_TRACE_SERVER_DATA_MAX_CONCURRENT_REQUESTS")]
    pub(crate) data_max_concurrent_requests: Option<usize>,

    /// Maximum concurrent in-flight witness fetches, independent of the data cap.
    /// Omit for unlimited. One global cap: recent and historical witness routes share it.
    #[clap(long, env = "DEBUG_TRACE_SERVER_WITNESS_MAX_CONCURRENT_REQUESTS")]
    pub(crate) witness_max_concurrent_requests: Option<usize>,

    /// Blocks fewer than this many blocks below the local tip fetch witnesses through the
    /// full witness endpoint chain (internal generator first); blocks at least this far below
    /// skip the first witness endpoint — the generator only retains about this window (its
    /// `BACKUP` env, deployed at 4096), so probing it for historical blocks is a guaranteed
    /// miss. Requires a generator plus at least one fallback witness endpoint (see
    /// `--witness-generator-endpoint`) and a local DB (`--data-dir`), whose tip
    /// anchors block age; otherwise all blocks use the full chain. Applies to request
    /// serving; the chain-sync prefetch routes by freshness against the remote head
    /// instead (frontier-fresh blocks give the generator a short exclusive grace).
    /// Should match the generator's `BACKUP`.
    #[clap(
        long,
        env = "DEBUG_TRACE_SERVER_WITNESS_LOCAL_WINDOW",
        default_value_t = data_provider::DEFAULT_WITNESS_LOCAL_WINDOW
    )]
    pub(crate) witness_local_window: u64,

    /// Witness-stage budget in seconds for blocks at or below the local tip. Defaults to the
    /// full `--witness-timeout` budget (tracking it when raised); lower it to fail fast on
    /// blocks whose witness is likely pruned everywhere. Clamped to `--witness-timeout`.
    #[clap(long, env = "DEBUG_TRACE_SERVER_WITNESS_OLD_BLOCK_TIMEOUT")]
    pub(crate) witness_old_block_timeout: Option<u64>,

    /// R2 S3 endpoint origin, e.g. `https://<account>.r2.cloudflarestorage.com` (no bucket
    /// path). With `--r2-bucket` and the credential flags, every witness fetch tries the
    /// bucket first, with the RPC witness chain as fallback — frontier probes usually miss
    /// (one fast 404) while historical fetches are served here. Requires a local DB
    /// (`--data-dir`) to anchor block age. Alternative target: `--r2-custom-domain`.
    #[clap(long, env = "DEBUG_TRACE_SERVER_R2_ENDPOINT")]
    pub(crate) r2_endpoint: Option<String>,

    /// Cloudflare custom domain fronting the witness bucket, e.g.
    /// `https://witness.example.com` (bare origin — objects are fetched as `/{key}`).
    /// Alternative to the `--r2-endpoint` credential quad: GETs go unsigned through the CDN
    /// edge, which multiplexes them over HTTP/2 and can serve the immutable witness objects
    /// from edge cache. Client-side routing, budgets, and fallback match the S3 target
    /// (including the `--data-dir` requirement); edge behavior is zone configuration —
    /// **any cache rule making these objects cacheable must set 404s to bypass cache**,
    /// or a pre-upload frontier miss gets pinned for the negative-cache TTL and a cached
    /// 404 can false-fire the below-band `missing` bucket-integrity alarm.
    #[clap(long, env = "DEBUG_TRACE_SERVER_R2_CUSTOM_DOMAIN")]
    pub(crate) r2_custom_domain: Option<String>,

    /// Cloudflare Access service-token client id, sent as `CF-Access-Client-Id` on every
    /// custom-domain GET. Omit when the domain is locked by an IP allowlist instead.
    /// Redacted like the secret: the id alone is enough to look up the token.
    #[clap(long, env = "DEBUG_TRACE_SERVER_R2_ACCESS_CLIENT_ID", hide_env_values = true)]
    pub(crate) r2_access_client_id: Option<RedactedSecret>,

    /// Cloudflare Access service-token client secret, sent as `CF-Access-Client-Secret`.
    /// Prefer the env var over the flag so the secret stays out of shell history and
    /// process listings.
    #[clap(long, env = "DEBUG_TRACE_SERVER_R2_ACCESS_CLIENT_SECRET", hide_env_values = true)]
    pub(crate) r2_access_client_secret: Option<RedactedSecret>,

    /// R2 bucket holding the archived witness objects. Requires `--r2-endpoint`.
    #[clap(long, env = "DEBUG_TRACE_SERVER_R2_BUCKET")]
    pub(crate) r2_bucket: Option<String>,

    /// R2 access key id (Object Read). Requires `--r2-endpoint`.
    #[clap(long, env = "DEBUG_TRACE_SERVER_R2_ACCESS_KEY_ID")]
    pub(crate) r2_access_key_id: Option<String>,

    /// R2 secret access key. Requires `--r2-endpoint`. Prefer the env var over the flag so
    /// the secret stays out of shell history and process listings.
    #[clap(long, env = "DEBUG_TRACE_SERVER_R2_SECRET_ACCESS_KEY", hide_env_values = true)]
    pub(crate) r2_secret_access_key: Option<RedactedSecret>,

    /// R2 connection-establishment timeout (milliseconds). A healthy handshake to the local
    /// anycast edge is tens of ms. On the S3 endpoint, hangs past this are the per-IP
    /// connection-budget mitigation's signature and keep landing in the connect phase, since
    /// every in-flight GET holds its own connection; they surface as retryable `connect`-kind
    /// errors, falling back to the RPC chain fast. The custom domain pools a single h2
    /// connection, so this bounds its first handshake and any reconnect — a path that breaks
    /// after that surfaces as `transport` against the per-attempt budget instead, until the
    /// keep-alive ping reaps the connection.
    ///
    /// An `Option` rather than a clap default so "explicitly set" stays distinguishable:
    /// setting it with no R2 target configured is rejected by name instead of being silently
    /// ignored. [`DEFAULT_CONNECT_TIMEOUT`] applies when it is absent.
    ///
    /// [`DEFAULT_CONNECT_TIMEOUT`]: stateless_r2::fetch::DEFAULT_CONNECT_TIMEOUT
    #[clap(
        long,
        env = "DEBUG_TRACE_SERVER_R2_CONNECT_TIMEOUT_MS",
        value_parser = clap::value_parser!(u64).range(100..),
    )]
    pub(crate) r2_connect_timeout_ms: Option<u64>,

    /// Maximum concurrent in-flight R2 witness GETs. Omit for unlimited. Deliberately
    /// separate from
    /// `--witness-max-concurrent-requests`: that cap sizes the shared RPC gateway, while R2
    /// tolerates far higher parallelism.
    ///
    /// On the custom-domain target keep this at or below the edge's per-connection stream
    /// limit (Cloudflare's is 100, advertised in its `SETTINGS_MAX_CONCURRENT_STREAMS`):
    /// anything above it queues inside the HTTP/2 connection rather than on this semaphore,
    /// where the wait counts against the per-attempt timeout and never reaches
    /// `debug_trace_r2_witness_queue_wait_seconds`. The fetcher warns at startup when the
    /// configured value exceeds the limit.
    #[clap(long, env = "DEBUG_TRACE_SERVER_R2_MAX_CONCURRENT_REQUESTS")]
    pub(crate) r2_max_concurrent_requests: Option<usize>,

    /// HTTP/2 connections the custom-domain target spreads its GETs over (default: 1).
    ///
    /// One `reqwest::Client` holds exactly one HTTP/2 connection and hyper opens no second one
    /// when the first saturates, so this is the only way past the edge's per-connection stream
    /// limit — and the only way a dropped connection stops taking every GET riding it down
    /// with it. `--r2-max-concurrent-requests` remains the cap across all of them, split evenly
    /// and rounded up, so raising this alone spreads the same concurrency thinner rather than
    /// lifting the ceiling; a count larger than that cap is rejected, since the surplus
    /// connections could never be filled.
    ///
    /// Taken as text and parsed after clap so a blank env line is diagnosed by the R2 rules,
    /// like every other blank `--r2-*` value, rather than aborting in clap's parser first.
    #[clap(long, env = "DEBUG_TRACE_SERVER_R2_CONNECTIONS")]
    pub(crate) r2_connections: Option<String>,

    /// Chain-sync pipeline tip buffer: stay this many blocks behind the upstream head so the
    /// fetcher does not race the witness generator — a fetch issued the moment a block appears
    /// typically arrives before its witness is written and burns a failed round plus a backoff
    /// sleep. 0 = fetch right at the head.
    #[clap(long, env = "DEBUG_TRACE_SERVER_TIP_BUFFER", default_value_t = 2)]
    pub(crate) tip_buffer: u64,

    /// Per-attempt RPC timeout (milliseconds). Must be ≥ 100ms.
    #[clap(
        long,
        env = "DEBUG_TRACE_SERVER_RPC_PER_ATTEMPT_TIMEOUT_MS",
        value_parser = clap::value_parser!(u64).range(100..),
    )]
    pub(crate) rpc_per_attempt_timeout_ms: Option<u64>,

    /// Logging configuration.
    #[command(flatten)]
    pub(crate) log: LogArgs,
}

/// Default number of blocks to keep in database.
const DEFAULT_BLOCKS_TO_KEEP: u64 = 1000;

/// Default pruner interval in seconds (5 minutes).
const DEFAULT_PRUNER_INTERVAL_SECS: u64 = 300;

/// Default floor of recent block bodies that size-based pruning never removes.
const DEFAULT_SIZE_PRUNE_MIN_RETAIN: u64 = 256;

/// Default execution-permit budget.
///
/// Just above the highest per-handler occupancy this server has been measured sustaining
/// with zero failures, computed by Little's law from that run's request-duration counters
/// rather than from its offered concurrency — the two differ by 3x, and the offered figure
/// would over-provision by the same factor. Deliberately above every clean measurement
/// rather than at a knee: no saturation point has been established for this workload, and a
/// default that throttles a known-good one is a worse failure than a loose bound.
const DEFAULT_ADMISSION_MAX_CONCURRENT: u64 = 640;

/// Default queue depth — roughly four seconds of backlog at the throughput measured on the
/// cold path, which keeps a full queue comfortably inside the block-fetch deadline.
const DEFAULT_ADMISSION_MAX_QUEUE: u64 = 8192;

/// Default budget for memory-hungry tracers. Derived from memory rather than throughput: a
/// single `prestateTracer` response over a large block has been measured near a gigabyte, so
/// this figure times `--max-response-size` is what to check against the host's memory limit.
const DEFAULT_ADMISSION_HEAVY_MAX_CONCURRENT: u64 = 8;

/// Cap on an inbound request body, pinned rather than left to the framework's default so the
/// envelope headroom below can be derived from it instead of guessed.
pub(crate) const MAX_REQUEST_BODY_SIZE: u32 = 10 * 1024 * 1024;

/// How much room `--max-batch-response-size` must leave above `--max-response-size`.
///
/// Our own check measures the bare result body; the framework's cap measures the whole
/// JSON-RPC response, envelope and client-supplied `id` included. Set the two caps equal and a
/// body that passes our check can still be swapped for an oversized-response error by the
/// framework — after the handler has already counted the request as served.
///
/// Derived rather than assumed: the only unbounded part of the envelope is the `id`, which the
/// client sends inside the request body, so [`MAX_REQUEST_BODY_SIZE`] bounds it outright. A
/// fixed guess would hold for sane ids and quietly fail for a client that pads one.
const RESPONSE_ENVELOPE_HEADROOM: u64 = MAX_REQUEST_BODY_SIZE as u64 + 1024;

/// Parses a human-readable size string into bytes.
///
/// Accepts suffixes: `KB` (1024), `MB` (1024²), `GB` (1024³). Case-insensitive.
/// Plain numbers are treated as raw bytes.
///
/// # Examples
/// ```text
/// "1GB"   -> 1_073_741_824
/// "512MB" -> 536_870_912
/// "100KB" -> 102_400
/// "1024"  -> 1_024
/// ```
fn parse_size(s: &str) -> Result<u64, String> {
    let s = s.trim();
    let upper = s.to_uppercase();

    let (num_str, multiplier) = if let Some(n) = upper.strip_suffix("GB") {
        (n, 1024u64 * 1024 * 1024)
    } else if let Some(n) = upper.strip_suffix("MB") {
        (n, 1024u64 * 1024)
    } else if let Some(n) = upper.strip_suffix("KB") {
        (n, 1024u64)
    } else {
        (upper.as_str(), 1u64)
    };

    let value: u64 = num_str.trim().parse().map_err(|e| format!("invalid size '{}': {}", s, e))?;

    value.checked_mul(multiplier).ok_or_else(|| format!("size overflow: '{}'", s))
}

/// Effective blocking trace worker count: explicit `--trace-max-concurrent`, or host CPU
/// parallelism when unset, always bounded to `[1, MAX_TRACE_CONCURRENT]`.
pub(crate) fn trace_max_concurrent(args: &Args) -> usize {
    args.trace_max_concurrent
        .map(|n| clamp_trace_max_concurrent(usize::try_from(n).unwrap_or(usize::MAX)))
        .unwrap_or_else(default_trace_max_concurrent)
}

/// Effective per-request [`TraceLimits`] derived from CLI flags, with the struct-log byte
/// budget clamped to `--max-response-size`.
pub(crate) fn trace_limits(args: &Args) -> TraceLimits {
    TraceLimits {
        timeout: std::time::Duration::from_secs(args.trace_timeout_secs),
        max_call_frames: args.trace_max_call_frames,
        max_logs: args.trace_max_logs,
        max_struct_log_bytes: args.trace_max_struct_log_bytes.min(args.max_response_size),
    }
}

/// Effective old-block witness budget in seconds: the flag when set (clamped to
/// `--witness-timeout`), otherwise the full `--witness-timeout` budget — raising the witness
/// budget also raises the old-block cap.
pub(crate) fn old_block_witness_timeout_secs(args: &Args) -> u64 {
    args.witness_old_block_timeout.unwrap_or(args.witness_timeout).min(args.witness_timeout)
}

/// The combined witness endpoint chain: the declared internal generator
/// (`--witness-generator-endpoint`) first when configured, then the durable fallbacks in
/// their configured order. Without the flag no endpoint is special — the chain is plain
/// failover.
pub(crate) fn witness_endpoint_chain(args: &Args) -> Vec<&str> {
    args.witness_generator_endpoint
        .as_deref()
        .into_iter()
        .chain(args.witness_endpoint.iter().map(String::as_str))
        .collect()
}

/// This binary's `--r2-*` flags, in the spellings its operators use.
fn r2_flags<'a>(args: &'a Args, tuning: &'a [R2TuningFlag<'a>]) -> R2Flags<'a> {
    R2Flags {
        endpoint: R2Flag::new("--r2-endpoint", args.r2_endpoint.as_deref()),
        bucket: R2Flag::new("--r2-bucket", args.r2_bucket.as_deref()),
        access_key_id: R2Flag::new("--r2-access-key-id", args.r2_access_key_id.as_deref()),
        secret_access_key: R2Flag::new(
            "--r2-secret-access-key",
            args.r2_secret_access_key.as_ref().map(AsRef::as_ref),
        ),
        custom_domain: R2Flag::new("--r2-custom-domain", args.r2_custom_domain.as_deref()),
        access_client_id: R2Flag::new(
            "--r2-access-client-id",
            args.r2_access_client_id.as_ref().map(AsRef::as_ref),
        ),
        access_client_secret: R2Flag::new(
            "--r2-access-client-secret",
            args.r2_access_client_secret.as_ref().map(AsRef::as_ref),
        ),
        connections: R2Flag::new("--r2-connections", args.r2_connections.as_deref()),
        max_concurrent_requests: R2CountFlag::new(
            "--r2-max-concurrent-requests",
            args.r2_max_concurrent_requests,
        ),
        tuning,
    }
}

/// Validates cross-flag invariants that clap cannot express per-field, and reports which R2
/// target the flags select so the construction below does not have to decide it a second time.
pub(crate) fn validate_args(args: &Args) -> Result<R2Config> {
    // Early, flag-named mirror of `PipelineConfig::validate` (see its doc for the rationale);
    // only meaningful with chain sync, where `blocks_to_keep` becomes the stale-reset
    // threshold.
    if args.data_dir.is_some() && args.tip_buffer >= args.blocks_to_keep {
        eyre::bail!(
            "--tip-buffer ({}) must be smaller than --blocks-to-keep ({})",
            args.tip_buffer,
            args.blocks_to_keep
        );
    }
    // A generator listed again under --witness-endpoint would put the generator back into the
    // historical route's fallback rotation — every historical fetch would probe the pruned
    // endpoint the routing exists to skip, silently. The likely cause is migrating to
    // --witness-generator-endpoint without removing the generator from the fallback list.
    if let Some(generator) = &args.witness_generator_endpoint &&
        args.witness_endpoint.contains(generator)
    {
        eyre::bail!(
            "--witness-generator-endpoint ({generator}) must not also appear in \
             --witness-endpoint: list the generator once, via the dedicated flag"
        );
    }
    // Every R2 coherence rule comes from the shared validator, so the two binaries cannot
    // drift. A bad `--r2-*` value fails fast here rather than surfacing later as
    // `kind="missing"`. The connect timeout is the one R2 flag those rules never see, so it is
    // listed here to be named when orphaned.
    let tuning =
        [R2TuningFlag::new("--r2-connect-timeout-ms", args.r2_connect_timeout_ms.is_some())];
    let config = validate_r2_flags(&r2_flags(args, &tuning))?;
    // R2 rides the witness stage, whose old-block budget clamp and generator-skip routing read
    // the local DB tip — and so does the band, which takes the higher of that and the tip
    // observed from request traffic. Without --data-dir each falls to its conservative branch.
    // An operator who configured R2 asked for the real route, so fail closed rather than run a
    // degraded one.
    if config.is_configured() && args.data_dir.is_none() {
        eyre::bail!(
            "the R2 witness route requires --data-dir: its banding, budget and routing \
             all read the local DB tip"
        );
    }
    // Shared with the admin RPC's setter, so the startup gate and the runtime gate cannot
    // enforce different rules.
    if !args.admission_disabled {
        admission::check_capacity_covers_batch(
            admission::Limit::new("--admission-max-concurrent", args.admission_max_concurrent),
            admission::Limit::new("--admission-max-queue", args.admission_max_queue),
            admission::Limit::new(
                "--batch-item-concurrency",
                u64::from(args.batch_item_concurrency),
            ),
        )
        .map_err(|e| eyre::eyre!(e))?;
    }
    // The batch builder holds whole entry bodies, so a batch cap below one entry's cap could
    // never assemble even a single maximal response — and it must clear it by enough for the
    // JSON-RPC envelope, or the framework can reject a body our own check just passed.
    let required_batch_cap = args.max_response_size.saturating_add(RESPONSE_ENVELOPE_HEADROOM);
    if args.max_batch_response_size < required_batch_cap {
        eyre::bail!(
            "--max-batch-response-size ({}) must be at least --max-response-size ({}) plus {} \
             bytes of headroom: a batch holds whole entry bodies, and the framework's cap counts \
             the JSON-RPC envelope and request id that our own size check does not",
            args.max_batch_response_size,
            args.max_response_size,
            RESPONSE_ENVELOPE_HEADROOM
        );
    }
    // The framework's response cap is a u32, and an over-cap batch bound is merely clamped
    // (batch truncation is a documented approximation) — but the per-response cap must fit
    // under that ceiling with the envelope, or bodies between the two would pass our own
    // check and still be swapped for the framework's oversized-response error after being
    // counted served, silently blunting `--max-response-size` above ~4 GiB.
    let framework_ceiling = u64::from(u32::MAX);
    if args.max_response_size.saturating_add(RESPONSE_ENVELOPE_HEADROOM) > framework_ceiling {
        eyre::bail!(
            "--max-response-size ({}) plus {} bytes of envelope headroom must fit the JSON-RPC \
             framework's u32 response ceiling ({}): a larger cap would accept bodies the \
             framework then rejects as oversized after they were counted served",
            args.max_response_size,
            RESPONSE_ENVELOPE_HEADROOM,
            framework_ceiling
        );
    }
    if args.trace_max_struct_log_bytes == 0 {
        eyre::bail!("--trace-max-struct-log-bytes must be at least 1 byte");
    }
    admin_bind_addr(args)?;
    Ok(config)
}

/// Parses `--admin-addr`, returning `None` when no admin listener was requested.
///
/// Pure, so `validate_args` can fail fast on a bad value at startup and `main` can ask again
/// for the parsed address without threading it through — the same shape
/// `old_block_witness_timeout_secs` already uses.
pub(crate) fn admin_bind_addr(args: &Args) -> Result<Option<SocketAddr>> {
    let Some(raw) = args.admin_addr.as_deref() else { return Ok(None) };
    let raw = raw.trim();
    // What a templated env file renders for a variable a role does not set.
    if raw.is_empty() {
        eyre::bail!(
            "--admin-addr was set to an empty value; omit it entirely to run without an \
             admin listener"
        );
    }
    // Deliberately an address literal, not a hostname: a name could resolve to a routable
    // address later, defeating the loopback check below.
    let addr: SocketAddr = raw.parse().map_err(|e| {
        eyre::eyre!("--admin-addr ({raw}) must be an address and port, e.g. 127.0.0.1:8546: {e}")
    })?;
    if !addr.ip().is_loopback() {
        eyre::bail!(
            "--admin-addr ({addr}) must bind loopback: this port has no authentication and \
             its setters can throttle request serving. Bind 127.0.0.1 or [::1] and reach it \
             through a port-forward or a sidecar"
        );
    }
    Ok(Some(addr))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Verifies that an endpoint flag accepts repeated flags, CSV values, and env var —
    /// ensuring container deployments configured purely via env are not silently limited
    /// to one endpoint (clap's `value_delimiter` applies to env-var values too).
    fn assert_endpoint_accepts_multiple_forms(
        flag: &str,
        env: &str,
        base: &[&str],
        extract: impl Fn(Args) -> Vec<String>,
    ) {
        let guard = stateless_test_utils::env::env_lock();
        let parse =
            |extra: &[&str]| extract(Args::try_parse_from(base.iter().chain(extra)).unwrap());

        assert_eq!(parse(&[flag, "http://a,http://b"]), ["http://a", "http://b"]);
        assert_eq!(
            parse(&[flag, "http://a,http://b", flag, "http://c"]),
            ["http://a", "http://b", "http://c"],
        );

        let from_env = stateless_test_utils::env::with_env_var(
            &guard,
            env,
            "http://a,http://b",
            || parse(&[]),
        );
        assert_eq!(from_env, ["http://a", "http://b"]);
    }

    /// `--rpc-endpoint` accepts repeated flags and CSV values, both on the CLI and via env var,
    /// mirroring `--witness-endpoint` behavior for multi-endpoint data RPC support.
    #[test]
    fn witness_endpoint_accepts_multiple_forms() {
        assert_endpoint_accepts_multiple_forms(
            "--witness-endpoint",
            "DEBUG_TRACE_SERVER_WITNESS_ENDPOINT",
            &["debug-trace-server", "--rpc-endpoint", "http://rpc"],
            |a| a.witness_endpoint,
        );
    }

    #[test]
    fn rpc_endpoint_accepts_multiple_forms() {
        assert_endpoint_accepts_multiple_forms(
            "--rpc-endpoint",
            "DEBUG_TRACE_SERVER_RPC_ENDPOINT",
            &["debug-trace-server", "--witness-endpoint", "http://w"],
            |a| a.rpc_endpoint,
        );
    }

    /// Parses `Args` from the minimal required flags plus `extra`. Callers must hold
    /// `stateless_test_utils::env::env_lock()` — parsing reads `DEBUG_TRACE_SERVER_*` env
    /// vars, so it must be serialized with the tests that mutate them.
    fn parse_args(extra: &[&str]) -> Args {
        let base =
            ["debug-trace-server", "--rpc-endpoint", "http://r", "--witness-endpoint", "http://w"];
        Args::try_parse_from(base.iter().chain(extra)).unwrap()
    }

    /// Pins the tiered-witness-routing knob defaults (`--witness-local-window` must track the
    /// generator's `BACKUP`, the old-block budget defaults to the full witness budget) and the
    /// CLI + env parsing of all three knobs — a typo in an env attribute string would
    /// otherwise ship silently to env-only container deployments.
    #[test]
    fn tiered_routing_flag_defaults() {
        let guard = stateless_test_utils::env::env_lock();

        let defaults = parse_args(&[]);
        assert_eq!(defaults.witness_local_window, data_provider::DEFAULT_WITNESS_LOCAL_WINDOW);
        assert_eq!(defaults.witness_old_block_timeout, None);
        assert_eq!(
            old_block_witness_timeout_secs(&defaults),
            data_provider::DEFAULT_WITNESS_TIMEOUT_SECS,
            "old blocks default to the full witness budget",
        );
        assert_eq!(defaults.tip_buffer, 2);

        // The unset default tracks a raised --witness-timeout; an explicit flag wins.
        assert_eq!(old_block_witness_timeout_secs(&parse_args(&["--witness-timeout", "20"])), 20);
        assert_eq!(
            old_block_witness_timeout_secs(&parse_args(&[
                "--witness-timeout",
                "20",
                "--witness-old-block-timeout",
                "3"
            ])),
            3
        );

        assert_eq!(parse_args(&["--tip-buffer", "0"]).tip_buffer, 0);
        assert_eq!(parse_args(&["--witness-local-window", "128"]).witness_local_window, 128);
        assert_eq!(
            parse_args(&["--witness-old-block-timeout", "3"]).witness_old_block_timeout,
            Some(3)
        );

        let env = |name, value: &str| {
            stateless_test_utils::env::with_env_var(&guard, name, value, || parse_args(&[]))
        };
        assert_eq!(env("DEBUG_TRACE_SERVER_TIP_BUFFER", "5").tip_buffer, 5);
        assert_eq!(env("DEBUG_TRACE_SERVER_WITNESS_LOCAL_WINDOW", "256").witness_local_window, 256);
        assert_eq!(
            env("DEBUG_TRACE_SERVER_WITNESS_OLD_BLOCK_TIMEOUT", "4").witness_old_block_timeout,
            Some(4)
        );
    }

    /// Pins the block-data cache knob: 1 GB default, size-suffix parsing, "0" disables, and
    /// the env attribute string.
    #[test]
    fn block_data_cache_flag_default_env_and_disable() {
        let guard = stateless_test_utils::env::env_lock();

        assert_eq!(parse_args(&[]).block_data_cache_max_size, DEFAULT_BLOCK_DATA_CACHE_MAX_BYTES);
        assert_eq!(parse_args(&["--block-data-cache-max-size", "0"]).block_data_cache_max_size, 0);
        assert_eq!(
            parse_args(&["--block-data-cache-max-size", "512MB"]).block_data_cache_max_size,
            512 * 1024 * 1024
        );

        let from_env = stateless_test_utils::env::with_env_var(
            &guard,
            "DEBUG_TRACE_SERVER_BLOCK_DATA_CACHE_MAX_SIZE",
            "2GB",
            || parse_args(&[]),
        );
        assert_eq!(from_env.block_data_cache_max_size, 2 * 1024 * 1024 * 1024);
    }

    /// The witness chain puts the declared generator at index 0; without the flag no endpoint
    /// is special — even a multi-endpoint list is plain failover, keeping its pre-routing
    /// behavior.
    #[test]
    fn witness_generator_endpoint_chain() {
        let guard = stateless_test_utils::env::env_lock();

        // Typed flag: generator prepended ahead of the fallbacks.
        let typed = parse_args(&["--witness-generator-endpoint", "http://gen"]);
        assert_eq!(witness_endpoint_chain(&typed), vec!["http://gen", "http://w"]);

        // Multiple fallbacks keep their order after the generator.
        let multi = parse_args(&[
            "--witness-generator-endpoint",
            "http://gen",
            "--witness-endpoint",
            "http://w2",
        ]);
        assert_eq!(witness_endpoint_chain(&multi), vec!["http://gen", "http://w", "http://w2"]);

        // No flag: plain failover chains, regardless of endpoint count.
        assert_eq!(witness_endpoint_chain(&parse_args(&[])), vec!["http://w"]);
        let failover_pair = parse_args(&["--witness-endpoint", "http://w2"]);
        assert_eq!(witness_endpoint_chain(&failover_pair), vec!["http://w", "http://w2"]);

        // Generator-only: --witness-endpoint becomes optional, chain is the lone generator.
        let gen_only = Args::try_parse_from([
            "debug-trace-server",
            "--rpc-endpoint",
            "http://r",
            "--witness-generator-endpoint",
            "http://gen",
        ])
        .unwrap();
        assert_eq!(witness_endpoint_chain(&gen_only), vec!["http://gen"]);
        // Neither witness flag: still rejected.
        assert!(
            Args::try_parse_from(["debug-trace-server", "--rpc-endpoint", "http://r"]).is_err()
        );

        // The generator duplicated in the fallback list is a rejected misconfiguration —
        // it would put the generator back into the historical route's rotation.
        let dup = parse_args(&["--witness-generator-endpoint", "http://w"]);
        assert!(validate_args(&dup).is_err());
        assert!(validate_args(&typed).is_ok());

        // Env var parity with the CLI flag.
        let from_env = stateless_test_utils::env::with_env_var(
            &guard,
            "DEBUG_TRACE_SERVER_WITNESS_GENERATOR_ENDPOINT",
            "http://gen-env",
            || parse_args(&[]),
        );
        assert_eq!(from_env.witness_generator_endpoint.as_deref(), Some("http://gen-env"));
    }

    /// `--tip-buffer` must stay below `--blocks-to-keep` when chain sync is enabled: the
    /// pipeline's built-in lag would otherwise satisfy the stale-reset test on every
    /// transient restart. Inert in stateless mode, where neither flag is used.
    #[test]
    fn tip_buffer_must_stay_below_blocks_to_keep() {
        let _guard = stateless_test_utils::env::env_lock();

        // Stateless mode (no data dir): both flags are inert, any combination is accepted.
        assert!(validate_args(&parse_args(&["--tip-buffer", "2000"])).is_ok());

        let with_db = |extra: &[&str]| {
            let mut v = vec!["--data-dir", "/tmp/x"];
            v.extend_from_slice(extra);
            parse_args(&v)
        };
        assert!(validate_args(&with_db(&[])).is_ok());
        assert!(validate_args(&with_db(&["--tip-buffer", "999"])).is_ok());
        assert!(validate_args(&with_db(&["--tip-buffer", "1000"])).is_err());
        assert!(validate_args(&with_db(&["--tip-buffer", "5", "--blocks-to-keep", "5"])).is_err());
    }

    /// Verifies a concurrency cap flag parses via CLI and env var, and defaults to `None`.
    fn assert_concurrency_flag(
        flag: &str,
        env: &str,
        base: &[&str],
        extract: impl Fn(Args) -> Option<usize>,
    ) {
        let guard = stateless_test_utils::env::env_lock();
        let parse =
            |extra: &[&str]| extract(Args::try_parse_from(base.iter().chain(extra)).unwrap());

        assert_eq!(parse(&[]), None);
        assert_eq!(parse(&[flag, "7"]), Some(7));

        let from_env = stateless_test_utils::env::with_env_var(&guard, env, "12", || parse(&[]));
        assert_eq!(from_env, Some(12));
    }

    /// Response-cache flags: disabling is a dedicated flag (CLI + env), and 0 estimated
    /// items — the old disable convention — is rejected at parse time on both paths, so a
    /// deployment still exporting `..._ESTIMATED_ITEMS=0` fails loudly instead of silently
    /// running uncached.
    #[test]
    fn response_cache_flags() {
        let guard = stateless_test_utils::env::env_lock();

        let defaults = parse_args(&[]);
        assert!(!defaults.response_cache_disabled);
        assert_eq!(
            defaults.response_cache_estimated_items,
            DEFAULT_RESPONSE_CACHE_ESTIMATED_ITEMS as u64
        );

        assert!(parse_args(&["--response-cache-disabled"]).response_cache_disabled);
        assert_eq!(
            parse_args(&["--response-cache-estimated-items", "50000"])
                .response_cache_estimated_items,
            50_000
        );

        let base =
            ["debug-trace-server", "--rpc-endpoint", "http://r", "--witness-endpoint", "http://w"];
        assert!(
            Args::try_parse_from(base.iter().chain(&["--response-cache-estimated-items", "0"]))
                .is_err(),
            "0 estimated items must be rejected at parse time"
        );
        let env_zero_rejected = stateless_test_utils::env::with_env_var(
            &guard,
            "DEBUG_TRACE_SERVER_RESPONSE_CACHE_ESTIMATED_ITEMS",
            "0",
            || Args::try_parse_from(base).is_err(),
        );
        assert!(env_zero_rejected, "0 estimated items via env must be rejected at parse time");

        let disabled_via_env = stateless_test_utils::env::with_env_var(
            &guard,
            "DEBUG_TRACE_SERVER_RESPONSE_CACHE_DISABLED",
            "true",
            || parse_args(&[]).response_cache_disabled,
        );
        assert!(disabled_via_env);
    }

    /// Compression kill switch: compression defaults on, disable via CLI or env.
    #[test]
    fn response_compression_flag() {
        let guard = stateless_test_utils::env::env_lock();

        assert!(!parse_args(&[]).response_compression_disabled);
        assert!(parse_args(&["--response-compression-disabled"]).response_compression_disabled);

        let disabled_via_env = stateless_test_utils::env::with_env_var(
            &guard,
            "DEBUG_TRACE_SERVER_RESPONSE_COMPRESSION_DISABLED",
            "true",
            || parse_args(&[]).response_compression_disabled,
        );
        assert!(disabled_via_env);
    }

    #[test]
    fn admission_flag_defaults_and_env() {
        let guard = stateless_test_utils::env::env_lock();

        let args = parse_args(&[]);
        assert_eq!(args.admission_max_concurrent, DEFAULT_ADMISSION_MAX_CONCURRENT);
        assert_eq!(args.admission_max_queue, DEFAULT_ADMISSION_MAX_QUEUE);
        assert_eq!(args.admission_heavy_max_concurrent, DEFAULT_ADMISSION_HEAVY_MAX_CONCURRENT);
        assert!(!args.admission_disabled);
        assert_eq!(args.max_response_size, 256 * 1024 * 1024);
        assert_eq!(args.max_batch_response_size, 1024 * 1024 * 1024);
        assert!(args.admin_addr.is_none());

        // Zero execution permits would park every request forever; zero queue is a legitimate
        // "execute or shed" configuration and must stay accepted.
        let base =
            ["debug-trace-server", "--rpc-endpoint", "http://r", "--witness-endpoint", "http://w"];
        for flag in ["--admission-max-concurrent", "--admission-heavy-max-concurrent"] {
            assert!(
                Args::try_parse_from(base.iter().chain(&[flag, "0"])).is_err(),
                "{flag} 0 must be rejected at parse time"
            );
        }
        assert_eq!(parse_args(&["--admission-max-queue", "0"]).admission_max_queue, 0);

        // Env attributes are what container deployments actually use, and a typo in one ships
        // silently — a default-looking value with nothing pointing at the cause. Each case
        // names its own accessor, so a new variable cannot be misrouted by a catch-all arm.
        let assert_env_reaches = |var: &str, value: &str, field: fn(&Args) -> u64| {
            let read = stateless_test_utils::env::with_env_var(&guard, var, value, || {
                field(&parse_args(&[]))
            });
            assert_eq!(read.to_string(), value, "{var} did not reach its field");
        };
        assert_env_reaches("DEBUG_TRACE_SERVER_ADMISSION_MAX_CONCURRENT", "77", |args| {
            args.admission_max_concurrent
        });
        assert_env_reaches("DEBUG_TRACE_SERVER_ADMISSION_MAX_QUEUE", "78", |args| {
            args.admission_max_queue
        });
        assert_env_reaches("DEBUG_TRACE_SERVER_ADMISSION_HEAVY_MAX_CONCURRENT", "79", |args| {
            args.admission_heavy_max_concurrent
        });

        let sizes = stateless_test_utils::env::with_env_var(
            &guard,
            "DEBUG_TRACE_SERVER_MAX_RESPONSE_SIZE",
            "64MB",
            || parse_args(&[]).max_response_size,
        );
        assert_eq!(sizes, 64 * 1024 * 1024);
    }

    /// The admin port has no authentication and its setters can throttle request serving, so a
    /// non-loopback bind is refused by name rather than warned about.
    #[test]
    fn admin_addr_must_be_a_loopback_literal() {
        let _guard = stateless_test_utils::env::env_lock();
        for accepted in ["127.0.0.1:8546", "127.0.0.5:1", "[::1]:8546"] {
            let args = parse_args(&["--admin-addr", accepted]);
            assert!(admin_bind_addr(&args).is_ok(), "{accepted} should be accepted");
        }

        // A hostname is refused even when it resolves to loopback today: it could resolve
        // elsewhere later, which would defeat the check silently.
        for rejected in ["0.0.0.0:8546", "10.1.2.3:8546", "[::]:8546", "localhost:8546", "8546"] {
            let args = parse_args(&["--admin-addr", rejected]);
            let err = admin_bind_addr(&args).unwrap_err().to_string();
            assert!(err.contains("--admin-addr"), "the error must name the flag: {err}");
        }

        // What a templated env file renders for a variable a role does not set.
        let args = parse_args(&["--admin-addr", "  "]);
        assert!(admin_bind_addr(&args).unwrap_err().to_string().contains("--admin-addr"));

        assert!(admin_bind_addr(&parse_args(&[])).unwrap().is_none(), "absent means disabled");
    }

    /// A gate with less total capacity than one batch's concurrent entries sheds part of every
    /// batch on a completely idle server — caught at startup, by name.
    #[test]
    fn admission_capacity_must_cover_one_batch() {
        let _guard = stateless_test_utils::env::env_lock();
        let args = parse_args(&[
            "--batch-item-concurrency",
            "16",
            "--admission-max-concurrent",
            "4",
            "--admission-max-queue",
            "4",
        ]);
        let err = validate_args(&args).expect_err("8 of capacity cannot serve a 16-wide batch");
        let err = err.to_string();
        assert!(err.contains("--admission-max-concurrent"), "{err}");
        assert!(err.contains("--batch-item-concurrency"), "{err}");

        // The kill switch takes the rule out of play along with the gate.
        let args = parse_args(&[
            "--batch-item-concurrency",
            "16",
            "--admission-max-concurrent",
            "4",
            "--admission-max-queue",
            "4",
            "--admission-disabled",
        ]);
        assert!(validate_args(&args).is_ok());
    }

    /// A batch holds whole entry bodies, so a batch cap under one entry's cap could never
    /// assemble even a single maximal response.
    #[test]
    fn batch_response_cap_must_cover_one_response_plus_its_envelope() {
        let _guard = stateless_test_utils::env::env_lock();
        let args =
            parse_args(&["--max-response-size", "512MB", "--max-batch-response-size", "256MB"]);
        let err = validate_args(&args).expect_err("a batch cap below the entry cap").to_string();
        assert!(err.contains("--max-batch-response-size"), "{err}");

        // Equal caps are the trap: our own check measures the bare body while the framework's
        // measures the envelope too, so a body that just passes ours can still be swapped for
        // an oversized error after the handler counted the request as served.
        let equal =
            parse_args(&["--max-response-size", "512MB", "--max-batch-response-size", "512MB"]);
        let err = validate_args(&equal).expect_err("equal caps leave no envelope room").to_string();
        assert!(err.contains("headroom"), "the error must explain why equal is not enough: {err}");

        assert!(validate_args(&parse_args(&["--max-response-size", "512MB"])).is_ok());
    }

    /// The framework's response cap is a u32, so a per-response cap near or above 4 GiB
    /// would be silently undercut: bodies between the ceiling and the cap pass our own check
    /// and are then swapped for the framework's oversized-response error after being counted
    /// served. Rejected at startup, by name.
    #[test]
    fn response_cap_must_fit_the_framework_ceiling() {
        let _guard = stateless_test_utils::env::env_lock();
        let args = parse_args(&["--max-response-size", "5GB", "--max-batch-response-size", "11GB"]);
        let err = validate_args(&args).expect_err("5GB cannot fit a u32 ceiling").to_string();
        assert!(err.contains("--max-response-size"), "the error must name the flag: {err}");
        assert!(err.contains("ceiling"), "and say what it collided with: {err}");

        let ok = parse_args(&["--max-response-size", "2GB", "--max-batch-response-size", "3GB"]);
        assert!(validate_args(&ok).is_ok(), "well under the ceiling stays accepted");
    }

    /// Batch concurrency knob: default, CLI/env override, and the zero rejection.
    #[test]
    fn batch_item_concurrency_flag() {
        let guard = stateless_test_utils::env::env_lock();

        assert_eq!(
            parse_args(&[]).batch_item_concurrency,
            rpc_middleware::DEFAULT_BATCH_ITEM_CONCURRENCY
        );
        assert_eq!(parse_args(&["--batch-item-concurrency", "1"]).batch_item_concurrency, 1);

        let base =
            ["debug-trace-server", "--rpc-endpoint", "http://r", "--witness-endpoint", "http://w"];
        assert!(
            Args::try_parse_from(base.iter().chain(&["--batch-item-concurrency", "0"])).is_err(),
            "0 batch concurrency must be rejected at parse time (1 = sequential)"
        );

        let via_env = stateless_test_utils::env::with_env_var(
            &guard,
            "DEBUG_TRACE_SERVER_BATCH_ITEM_CONCURRENCY",
            "32",
            || parse_args(&[]).batch_item_concurrency,
        );
        assert_eq!(via_env, 32);
    }

    /// Pruner-guard flag: default, CLI override, and env parity.
    #[test]
    fn size_prune_min_retain_flag() {
        let guard = stateless_test_utils::env::env_lock();

        assert_eq!(parse_args(&[]).size_prune_min_retain, 256);
        assert_eq!(parse_args(&["--size-prune-min-retain", "1024"]).size_prune_min_retain, 1024);

        let retain_via_env = stateless_test_utils::env::with_env_var(
            &guard,
            "DEBUG_TRACE_SERVER_SIZE_PRUNE_MIN_RETAIN",
            "512",
            || parse_args(&[]).size_prune_min_retain,
        );
        assert_eq!(retain_via_env, 512);
    }

    /// Canonical-hash memo capacity: default, CLI override, env parity, and 0 rejected at
    /// parse time.
    #[test]
    fn canonical_hash_memo_capacity_flag() {
        let guard = stateless_test_utils::env::env_lock();

        assert_eq!(
            parse_args(&[]).canonical_hash_memo_capacity,
            data_provider::DEFAULT_CANONICAL_HASH_MEMO_CAPACITY
        );
        assert_eq!(
            parse_args(&["--canonical-hash-memo-capacity", "1000000"]).canonical_hash_memo_capacity,
            1_000_000
        );

        let base =
            ["debug-trace-server", "--rpc-endpoint", "http://r", "--witness-endpoint", "http://w"];
        assert!(
            Args::try_parse_from(base.iter().chain(&["--canonical-hash-memo-capacity", "0"]))
                .is_err(),
            "0 memo capacity must be rejected at parse time"
        );
        let via_env = stateless_test_utils::env::with_env_var(
            &guard,
            "DEBUG_TRACE_SERVER_CANONICAL_HASH_MEMO_CAPACITY",
            "4096",
            || parse_args(&[]).canonical_hash_memo_capacity,
        );
        assert_eq!(via_env, 4096);
    }

    #[test]
    fn data_max_concurrent_requests_flag_and_env() {
        assert_concurrency_flag(
            "--data-max-concurrent-requests",
            "DEBUG_TRACE_SERVER_DATA_MAX_CONCURRENT_REQUESTS",
            &[
                "debug-trace-server",
                "--rpc-endpoint",
                "http://rpc",
                "--witness-endpoint",
                "http://w",
            ],
            |a| a.data_max_concurrent_requests,
        );
    }

    #[test]
    fn witness_max_concurrent_requests_flag_and_env() {
        assert_concurrency_flag(
            "--witness-max-concurrent-requests",
            "DEBUG_TRACE_SERVER_WITNESS_MAX_CONCURRENT_REQUESTS",
            &[
                "debug-trace-server",
                "--rpc-endpoint",
                "http://rpc",
                "--witness-endpoint",
                "http://w",
            ],
            |a| a.witness_max_concurrent_requests,
        );
    }

    /// The S3 `--r2-*` set is all-or-nothing: any subset missing a member is rejected by
    /// `validate_args` naming what is absent, the full quad passes, and none-of-them stays
    /// valid. Rejection is post-parse throughout — clap carries no constraint here.
    #[test]
    fn r2_s3_flag_set_is_all_or_nothing() {
        // Parsing reads every `#[clap(env = ...)]` variable, so serialize with the
        // env-mutating tests.
        let _guard = stateless_test_utils::env::env_lock();
        let full = [
            "--r2-endpoint",
            "https://acc.r2.cloudflarestorage.com",
            "--r2-bucket",
            "witness-mainnet",
            "--r2-access-key-id",
            "ak",
            "--r2-secret-access-key",
            "sk",
        ];

        assert_eq!(parse_args(&full).r2_bucket.as_deref(), Some("witness-mainnet"));
        assert_eq!(
            parse_args(&full).r2_connect_timeout_ms,
            None,
            "unset; the fetcher default applies"
        );
        let with_timeout: Vec<&str> =
            full.iter().copied().chain(["--r2-connect-timeout-ms", "2000"]).collect();
        assert_eq!(parse_args(&with_timeout).r2_connect_timeout_ms, Some(2000));
        // A tuning flag explicitly set with no target must be rejected rather than silently
        // ignored — by name, from `validate_args`, with defaults staying exempt.
        let err = validate_args(&parse_args(&["--r2-connect-timeout-ms", "2000"]))
            .unwrap_err()
            .to_string();
        assert!(err.contains("--r2-connect-timeout-ms"), "{err}");
        let _ = parse_args(&[]); // no R2 flags stays valid

        // Dropping any one flag=value pair of the quad is rejected by `validate_args`, which
        // names the missing flag; clap's `requires` used to do it but could not (see `Args`).
        for skip in 0..4 {
            let partial: Vec<&str> = full
                .chunks(2)
                .enumerate()
                .filter(|(i, _)| *i != skip)
                .flat_map(|(_, pair)| pair.iter().copied())
                .chain(["--data-dir", "/tmp/dts-test"])
                .collect();
            let dropped = full[skip * 2];
            let err = validate_args(&parse_args(&partial)).unwrap_err().to_string();
            assert!(err.contains(dropped), "missing {dropped} must be named: {err}");
        }
    }

    /// `--help` prints an env-backed flag's current value unless the flag sets
    /// `hide_env_values`, so every secret `RedactedSecret` keeps out of `Debug` must stay out
    /// of the help text too.
    #[test]
    fn help_hides_r2_secret_values() {
        use clap::CommandFactory;
        use stateless_test_utils::env::{env_lock, with_env_vars};
        let guard = env_lock();
        let vars = [
            ("DEBUG_TRACE_SERVER_R2_ACCESS_CLIENT_ID", "leaked-client-id"),
            ("DEBUG_TRACE_SERVER_R2_ACCESS_CLIENT_SECRET", "leaked-client-secret"),
            ("DEBUG_TRACE_SERVER_R2_SECRET_ACCESS_KEY", "leaked-secret-access-key"),
        ];
        // clap reads the env when the command is built, so build it with all three set.
        let help = with_env_vars(&guard, &vars, || Args::command().render_long_help().to_string());
        for (name, value) in vars {
            assert!(help.contains(name), "help must still name {name}");
            assert!(!help.contains(value), "help prints the value of {name}");
        }
    }

    /// The custom-domain R2 target: stands alone (no credential quad), unlocks the shared
    /// tuning flags, is mutually exclusive with the S3 endpoint, and carries the Access
    /// token pair as an all-or-nothing add-on.
    #[test]
    fn r2_custom_domain_target_wiring() {
        let _guard = stateless_test_utils::env::env_lock();
        let base =
            ["debug-trace-server", "--rpc-endpoint", "http://r", "--witness-endpoint", "http://w"];
        let domain = ["--r2-custom-domain", "https://witness.example.com"];

        assert_eq!(
            parse_args(&domain).r2_custom_domain.as_deref(),
            Some("https://witness.example.com")
        );
        // The shared tuning flags belong to whichever target is configured, so each must be
        // accepted with the custom domain and still rejected by name with no target at all —
        // the direction a revert would break silently for every custom-domain deployment.
        let with_tuning: Vec<&str> = domain
            .iter()
            .copied()
            .chain([
                "--r2-connect-timeout-ms",
                "2000",
                "--r2-max-concurrent-requests",
                "48",
                "--r2-connections",
                "8",
            ])
            .collect();
        assert_eq!(parse_args(&with_tuning).r2_connect_timeout_ms, Some(2000));
        assert_eq!(parse_args(&with_tuning).r2_max_concurrent_requests, Some(48));
        assert_eq!(parse_args(&with_tuning).r2_connections.as_deref(), Some("8"));
        for orphan in [
            ["--r2-connect-timeout-ms", "2000"],
            ["--r2-max-concurrent-requests", "48"],
            ["--r2-connections", "8"],
        ] {
            let err = validate_args(&parse_args(&orphan)).unwrap_err().to_string();
            assert!(
                err.contains(orphan[0]),
                "{orphan:?} without either R2 target must be rejected by name: {err}",
            );
        }

        // The two read targets are mutually exclusive — rejected by `validate_args` with an
        // error naming both flags (clap's own rejection would name neither — see `Args`).
        let both = Args::try_parse_from(
            base.iter()
                .copied()
                .chain(domain)
                .chain([
                    "--r2-endpoint",
                    "https://acc.r2.cloudflarestorage.com",
                    "--r2-bucket",
                    "witness-mainnet",
                    "--r2-access-key-id",
                    "ak",
                    "--r2-secret-access-key",
                    "sk",
                    "--data-dir",
                    "/tmp/dts-test",
                ])
                .collect::<Vec<_>>(),
        )
        .expect("both targets must parse; rejection happens post-parse");
        let err = validate_args(&both).unwrap_err().to_string();
        assert!(err.contains("--r2-endpoint") && err.contains("--r2-custom-domain"), "{err}");

        // Access pair: each half requires the other, and both require the domain — rejected by
        // name, since a half-set pair would otherwise `zip` to `None` and build a working but
        // silently unauthenticated client.
        let half: Vec<&str> =
            domain.iter().copied().chain(["--r2-access-client-id", "tok"]).collect();
        let err = validate_args(&parse_args(&half)).unwrap_err().to_string();
        assert!(err.contains("--r2-access-client-secret"), "client id without secret: {err}");

        // The connection count is a multiplexing concept: zero of them builds a transport that
        // can carry nothing, and the HTTP/1.1 S3 target already opens a socket per in-flight
        // GET, so honouring a count there would promise a spread that never happens.
        let zero: Vec<&str> = domain.iter().copied().chain(["--r2-connections", "0"]).collect();
        let err = validate_args(&parse_args(&zero)).unwrap_err().to_string();
        assert!(err.contains("--r2-connections") && err.contains("at least 1"), "{err}");

        let on_s3 = Args::try_parse_from(
            base.iter()
                .copied()
                .chain([
                    "--r2-endpoint",
                    "https://acc.r2.cloudflarestorage.com",
                    "--r2-bucket",
                    "witness-mainnet",
                    "--r2-access-key-id",
                    "ak",
                    "--r2-secret-access-key",
                    "sk",
                    "--r2-connections",
                    "8",
                    "--data-dir",
                    "/tmp/dts-test",
                ])
                .collect::<Vec<_>>(),
        )
        .expect("rejection happens post-parse");
        let err = validate_args(&on_s3).unwrap_err().to_string();
        assert!(
            err.contains("--r2-connections") && err.contains("--r2-custom-domain"),
            "a connection count on the S3 target must be rejected by name: {err}"
        );

        let orphan_pair = ["--r2-access-client-id", "tok", "--r2-access-client-secret", "sk"];
        let err = validate_args(&parse_args(&orphan_pair)).unwrap_err().to_string();
        assert!(err.contains("--r2-custom-domain"), "token pair without the domain: {err}");
        let full: Vec<&str> = domain
            .iter()
            .copied()
            .chain(["--r2-access-client-id", "tok", "--r2-access-client-secret", "sk"])
            .collect();
        assert_eq!(parse_args(&full).r2_access_client_id.as_ref().map(|s| s.as_ref()), Some("tok"));
    }

    /// Custom-domain misconfigurations fail the same startup validation as the S3 flags:
    /// empty values and the data-dir-less combination.
    #[test]
    fn validate_args_rejects_custom_domain_misconfigurations() {
        let _guard = stateless_test_utils::env::env_lock();
        let dir = ["--data-dir", "/tmp/dts-test"];

        assert!(
            validate_args(&parse_args(&[
                "--r2-custom-domain",
                "https://w.example.com",
                dir[0],
                dir[1]
            ]))
            .is_ok()
        );
        assert!(
            validate_args(&parse_args(&["--r2-custom-domain", "https://w.example.com"])).is_err(),
            "custom domain without --data-dir must fail"
        );
        assert!(
            validate_args(&parse_args(&["--r2-custom-domain", "", dir[0], dir[1]])).is_err(),
            "empty custom domain must fail"
        );
        assert!(
            validate_args(&parse_args(&[
                "--r2-custom-domain",
                "https://w.example.com",
                "--r2-access-client-id",
                "tok",
                "--r2-access-client-secret",
                "",
                dir[0],
                dir[1],
            ]))
            .is_err(),
            "empty access secret must fail"
        );
        // A blank custom-domain env line over a working S3 config must get the named
        // empty-value error, not a phantom target conflict.
        let blank_over_s3 = parse_args(&[
            "--r2-endpoint",
            "https://acc.r2.cloudflarestorage.com",
            "--r2-bucket",
            "witness-mainnet",
            "--r2-access-key-id",
            "ak",
            "--r2-secret-access-key",
            "sk",
            "--r2-custom-domain",
            "",
            dir[0],
            dir[1],
        ]);
        let err = validate_args(&blank_over_s3).unwrap_err().to_string();
        assert!(err.contains("--r2-custom-domain") && err.contains("empty"), "{err}");
    }

    /// R2 misconfigurations fail startup validation: an empty value on any `--r2-*` flag
    /// (the shape of a failed env injection, which clap's presence-only `requires` cannot
    /// see) and the data-dir-less combination whose historical route can never fire.
    #[test]
    fn validate_args_rejects_r2_misconfigurations() {
        let _guard = stateless_test_utils::env::env_lock();
        let quad = [
            ("--r2-endpoint", "https://acc.r2.cloudflarestorage.com"),
            ("--r2-bucket", "witness-mainnet"),
            ("--r2-access-key-id", "ak"),
            ("--r2-secret-access-key", "sk"),
        ];
        let build = |empty: Option<&str>, data_dir: bool| {
            let mut v = vec![
                "debug-trace-server",
                "--rpc-endpoint",
                "http://r",
                "--witness-endpoint",
                "http://w",
            ];
            for (flag, value) in quad {
                v.push(flag);
                v.push(if empty == Some(flag) { "" } else { value });
            }
            if data_dir {
                v.extend(["--data-dir", "/tmp/dts-test"]);
            }
            Args::try_parse_from(v).unwrap()
        };

        assert!(validate_args(&build(None, true)).is_ok());
        // Explicitly configured R2 without a local DB is inert — fail closed, not warn.
        assert!(validate_args(&build(None, false)).is_err());
        // Any single empty value must fail instead of building a live source over it.
        for (flag, _) in quad {
            assert!(validate_args(&build(Some(flag), true)).is_err(), "{flag} empty must fail");
        }
    }

    #[test]
    fn trace_bounds_flags_defaults_env_and_validation() {
        let guard = stateless_test_utils::env::env_lock();

        let defaults = parse_args(&[]);
        assert_eq!(defaults.trace_max_concurrent, None);
        assert_eq!(trace_max_concurrent(&defaults), default_trace_max_concurrent());
        assert_eq!(
            trace_limits(&defaults),
            TraceLimits {
                timeout: std::time::Duration::from_secs(DEFAULT_TRACE_TIMEOUT_SECS),
                max_call_frames: DEFAULT_TRACE_MAX_CALL_FRAMES,
                max_logs: DEFAULT_TRACE_MAX_LOGS,
                max_struct_log_bytes: DEFAULT_TRACE_MAX_STRUCT_LOG_BYTES,
            }
        );

        // Struct-log byte budget clamps to --max-response-size when smaller.
        let clamped = parse_args(&["--max-response-size", "16MB"]);
        assert_eq!(trace_limits(&clamped).max_struct_log_bytes, 16 * 1024 * 1024);

        // Zero values and values above the thread-pool and timeout ceilings are rejected.
        let base =
            ["debug-trace-server", "--rpc-endpoint", "http://r", "--witness-endpoint", "http://w"];
        let over_concurrent = (MAX_TRACE_CONCURRENT + 1).to_string();
        let over_timeout = (MAX_TRACE_TIMEOUT_SECS + 1).to_string();
        for (flag, value) in [
            ("--trace-max-concurrent", "0"),
            ("--trace-timeout-secs", "0"),
            ("--trace-max-call-frames", "0"),
            ("--trace-max-logs", "0"),
            ("--trace-max-concurrent", over_concurrent.as_str()),
            ("--trace-timeout-secs", over_timeout.as_str()),
        ] {
            assert!(
                Args::try_parse_from(base.iter().chain(&[flag, value])).is_err(),
                "{flag} {value} must be rejected"
            );
        }
        assert!(
            validate_args(&parse_args(&["--trace-max-struct-log-bytes", "0"])).is_err(),
            "zero struct-log byte budget must be rejected"
        );

        // Every flag is settable from its environment variable.
        let from_env = |var, value| {
            stateless_test_utils::env::with_env_var(&guard, var, value, || parse_args(&[]))
        };
        let args = from_env("DEBUG_TRACE_SERVER_TRACE_MAX_CONCURRENT", "6");
        assert_eq!(args.trace_max_concurrent, Some(6));
        let args = from_env("DEBUG_TRACE_SERVER_TRACE_TIMEOUT_SECS", "45");
        assert_eq!(args.trace_timeout_secs, 45);
        let args = from_env("DEBUG_TRACE_SERVER_TRACE_MAX_CALL_FRAMES", "1234");
        assert_eq!(args.trace_max_call_frames, 1234);
        let args = from_env("DEBUG_TRACE_SERVER_TRACE_MAX_LOGS", "5678");
        assert_eq!(args.trace_max_logs, 5678);
        let args = from_env("DEBUG_TRACE_SERVER_TRACE_MAX_STRUCT_LOG_BYTES", "32MB");
        assert_eq!(args.trace_max_struct_log_bytes, 32 * 1024 * 1024);

        // Default and explicit worker counts are always clamped to `[1, MAX_TRACE_CONCURRENT]`.
        assert!((1..=MAX_TRACE_CONCURRENT as usize).contains(&default_trace_max_concurrent()));
        assert_eq!(clamp_trace_max_concurrent(0), 1);
        assert_eq!(clamp_trace_max_concurrent(16), 16);
        assert_eq!(clamp_trace_max_concurrent(4096), 4096);
        assert_eq!(clamp_trace_max_concurrent(4097), MAX_TRACE_CONCURRENT as usize);
        assert_eq!(clamp_trace_max_concurrent(usize::MAX), MAX_TRACE_CONCURRENT as usize);
        assert_eq!(
            trace_max_concurrent(&parse_args(&["--trace-max-concurrent", "4096"])),
            MAX_TRACE_CONCURRENT as usize
        );
    }
}
