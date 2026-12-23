//! App lifecycle: CLI parsing, tracing/metrics setup, DB construction, and handoff to workers.

use std::{path::PathBuf, sync::Arc, time::Duration};

use alloy_primitives::BlockHash;
use clap::{CommandFactory, Parser, error::ErrorKind};
use eyre::Result;
use stateless_common::{
    BackoffPolicy, R2CountFlag, R2Flag, R2Flags, R2TuningFlag, R2WitnessTransport, RedactedSecret,
    RpcClient, RpcClientConfig, logging::LogArgs, validate_r2_flags,
};
use stateless_core::{ChainConfig, ContractStore};
use stateless_db::ContractCache;
use tracing::{info, warn};

use crate::{
    anchor,
    chain_sync::{ValidatorFetcher, ValidatorProcessor},
    metrics,
    r2_witness::R2WitnessClient,
    replay, runner,
    validator_db::ValidatorDB,
};

/// Database filename for the validator.
pub const VALIDATOR_DB_FILENAME: &str = "validator.redb";

/// Default `--tip-buffer`. The validator races the upstream witness generator, so it stays
/// 3 blocks behind by default. Core's `PipelineConfig::tip_buffer` defaults to `0` because
/// the buffer is opt-in per binary; the validator opts in here.
const DEFAULT_TIP_BUFFER: u64 = 3;

/// Loads or creates a [`ChainConfig`] from the database or a genesis file.
///
/// When loading from a file, only `{"config": <object>}` is persisted into `GENESIS_CONFIG` so
/// large unused `alloc` blobs and non-`alloy_genesis` top-level shapes (such as `"alloc": []`)
/// never enter `validator.redb` and break emergency rollback to `alloy_genesis::Genesis`.
pub fn load_or_create_chain_config(
    validator_db: &ValidatorDB,
    genesis_file: Option<&str>,
) -> Result<ChainConfig> {
    use eyre::WrapErr as _;

    match genesis_file {
        Some(path) => {
            info!(path, "Loading genesis from file");
            let bytes = std::fs::read(path)
                .wrap_err_with(|| format!("Failed to read genesis file {path}"))?;
            let config = ChainConfig::from_genesis_json(&bytes)
                .wrap_err_with(|| format!("Failed to parse genesis file {path}"))?;
            let normalized = normalize_genesis_json(&bytes)
                .wrap_err_with(|| format!("Failed to normalize genesis file {path}"))?;
            validator_db.store_genesis(&normalized)?;
            Ok(config)
        }
        None => {
            info!("Loading genesis from database");
            let bytes = validator_db.load_genesis()?.ok_or_else(|| {
                eyre::eyre!("No genesis config found. Please provide --genesis-file on first run.")
            })?;
            ChainConfig::from_genesis_json(&bytes).wrap_err("Failed to parse stored genesis config")
        }
    }
}

/// Normalizes raw genesis JSON to `{"config": <object>}` so persisted `GENESIS_CONFIG` rows omit
/// unused top-level fields (e.g. `alloc`) and remain parseable by both
/// [`ChainConfig::from_genesis_json`] and legacy `alloy_genesis::Genesis` on rollback.
///
/// Deserializing through a typed wrapper lets `serde_json` skip large unused top-level blobs
/// (such as multi-GiB `alloc` maps) via `IgnoredAny` without allocating them in memory, while
/// still requiring `config` to be present, unique, and a JSON object.
fn normalize_genesis_json(bytes: &[u8]) -> Result<Vec<u8>> {
    #[derive(serde::Deserialize, serde::Serialize)]
    struct NormalizedGenesis {
        config: serde_json::Map<String, serde_json::Value>,
    }

    let doc: NormalizedGenesis = serde_json::from_slice(bytes)?;
    Ok(serde_json::to_vec(&doc)?)
}

/// Command line arguments for the stateless validator.
#[derive(Parser, Debug)]
#[clap(author, version, about, long_about = None)]
pub struct CommandLineArgs {
    /// Directory path where validator data and database files will be stored.
    #[clap(long, env = "STATELESS_VALIDATOR_DATA_DIR")]
    pub data_dir: String,

    /// One or more JSON-RPC API endpoints for fetching blockchain data (tried in order).
    /// Accepts repeated flags (`--rpc-endpoint a --rpc-endpoint b`) or a comma-separated
    /// list (`--rpc-endpoint a,b`, also via the env var).
    #[clap(
        long,
        env = "STATELESS_VALIDATOR_RPC_ENDPOINT",
        required = true,
        value_delimiter = ',',
        action = clap::ArgAction::Append,
    )]
    pub rpc_endpoint: Vec<String>,

    /// One or more MegaETH JSON-RPC API endpoints for fetching witness data (tried in order).
    /// Accepts repeated flags (`--witness-endpoint a --witness-endpoint b`) or a comma-separated
    /// list (`--witness-endpoint a,b`, also via the env var).
    ///
    /// Always required. With the `--r2-*` flags configured it is the fallback path behind R2;
    /// without them it is the only witness path.
    #[clap(
        long,
        env = "STATELESS_VALIDATOR_WITNESS_ENDPOINT",
        value_delimiter = ',',
        action = clap::ArgAction::Append,
    )]
    pub witness_endpoint: Vec<String>,

    /// R2 S3 endpoint origin, e.g. `https://<account>.r2.cloudflarestorage.com` (no bucket path).
    /// Configuring it (with its credential quad) turns on the R2 witness route: every witness
    /// fetch tries the bucket before the `--witness-endpoint` chain. `--r2-custom-domain` is
    /// the alternative target, mutually exclusive with it and rejected at startup by name.
    #[clap(long, env = "STATELESS_VALIDATOR_R2_ENDPOINT")]
    pub r2_endpoint: Option<String>,

    /// Cloudflare custom domain fronting the witness bucket, e.g. `https://witness.example.com`
    /// (bare origin — objects are fetched as `/{key}`). Alternative to the `--r2-endpoint`
    /// credential quad: GETs go unsigned through the CDN edge, which multiplexes them over
    /// HTTP/2 and can serve the immutable witness objects from edge cache.
    /// ⚠ **Any edge cache rule making these objects cacheable must set 404s to bypass cache.**
    /// A pre-upload frontier miss is the routine near-tip outcome, so an edge-cached 404 would
    /// pin those blocks onto the RPC fallback for the negative-cache TTL and false-fire the
    /// `kind="missing"` bucket-integrity alarm once they age past the frontier band.
    #[clap(long, env = "STATELESS_VALIDATOR_R2_CUSTOM_DOMAIN")]
    pub r2_custom_domain: Option<String>,

    /// Cloudflare Access service-token client id, sent as `CF-Access-Client-Id` on every
    /// custom-domain GET. Omit when the domain is locked by an IP allowlist instead.
    /// Redacted like the secret: the id alone is enough to look up the token.
    #[clap(long, env = "STATELESS_VALIDATOR_R2_ACCESS_CLIENT_ID", hide_env_values = true)]
    pub r2_access_client_id: Option<RedactedSecret>,

    /// Cloudflare Access service-token client secret, sent as `CF-Access-Client-Secret`. Prefer
    /// the env var over the flag.
    #[clap(long, env = "STATELESS_VALIDATOR_R2_ACCESS_CLIENT_SECRET", hide_env_values = true)]
    pub r2_access_client_secret: Option<RedactedSecret>,

    /// R2 bucket holding the witnesses (e.g. `witness-mainnet`). Required for the S3-endpoint
    /// target (not used with `--r2-custom-domain`).
    #[clap(long, env = "STATELESS_VALIDATOR_R2_BUCKET")]
    pub r2_bucket: Option<String>,

    /// R2 access key id (Object Read). Required for the S3-endpoint target (not used with
    /// `--r2-custom-domain`).
    #[clap(long, env = "STATELESS_VALIDATOR_R2_ACCESS_KEY_ID")]
    pub r2_access_key_id: Option<String>,

    /// R2 secret access key. Required for the S3-endpoint target (not used with
    /// `--r2-custom-domain`). Prefer the env var over the flag.
    #[clap(long, env = "STATELESS_VALIDATOR_R2_SECRET_ACCESS_KEY", hide_env_values = true)]
    pub r2_secret_access_key: Option<RedactedSecret>,

    /// R2 connection-establishment timeout (milliseconds). A healthy handshake to the local
    /// anycast edge is tens of ms; hangs past this are the S3 endpoint's per-IP
    /// connection-budget mitigation (one connection per in-flight GET) and surface as retryable
    /// `connect` errors. The custom domain pools one h2 connection, so this bounds its
    /// handshake and reconnects only.
    ///
    /// An `Option` so "explicitly set" stays distinguishable; [`DEFAULT_CONNECT_TIMEOUT`]
    /// applies when absent, and setting it with no R2 target is rejected at startup by name.
    ///
    /// [`DEFAULT_CONNECT_TIMEOUT`]: stateless_r2::fetch::DEFAULT_CONNECT_TIMEOUT
    #[clap(
        long,
        env = "STATELESS_VALIDATOR_R2_CONNECT_TIMEOUT_MS",
        value_parser = clap::value_parser!(u64).range(100..),
    )]
    pub r2_connect_timeout_ms: Option<u64>,

    /// HTTP/2 connections the custom-domain target spreads its GETs over (default: 1).
    ///
    /// One `reqwest::Client` holds exactly one h2 connection and hyper opens no second when it
    /// saturates, so this is the only way past the edge's per-connection stream limit, and the
    /// only way one dropped connection stops taking a whole window of blocks onto the RPC
    /// fallback with it. `--r2-max-concurrent-requests` stays the cap across all of them, split
    /// evenly, so raising this alone spreads the same concurrency thinner; a count above that
    /// cap is rejected.
    ///
    /// Text rather than a number so a blank env line is diagnosed by the R2 rules, not by clap.
    #[clap(long, env = "STATELESS_VALIDATOR_R2_CONNECTIONS")]
    pub r2_connections: Option<String>,

    /// Optional inclusive end block: validate up to this height, then stop cleanly. Used to slice
    /// a fixed block range across multiple servers. Omit to follow the chain tip indefinitely.
    /// Note: the run only completes once the chain reaches `end_block + tip_buffer`.
    #[clap(long, env = "STATELESS_VALIDATOR_END_BLOCK")]
    pub end_block: Option<u64>,

    /// Trusted anchor block hash; validation starts at the block above it.
    ///
    /// Required when the data dir holds no validated chain yet. Omit it to resume the stored
    /// chain: with one stored, it is accepted only together with `--force-anchor`, which replaces
    /// that chain and clears its validated progress, even for the same anchor. The block must be
    /// on the canonical chain of `--rpc-endpoint`; startup fails otherwise, naming the chain head
    /// (the highest usable anchor).
    #[clap(long, env = "STATELESS_VALIDATOR_START_BLOCK")]
    pub start_block: Option<BlockHash>,

    /// Replace the stored validated chain with one anchored at `--start-block`, clearing its
    /// validated progress. Requires `--start-block`, so a `--block-list` run cannot take it.
    ///
    /// `STATELESS_VALIDATOR_FORCE_ANCHOR=false` is the same as leaving it out.
    #[clap(long, env = "STATELESS_VALIDATOR_FORCE_ANCHOR")]
    pub force_anchor: bool,

    /// Path to the genesis JSON file for chain configuration.
    /// Required on first run, optional on subsequent runs (loads from database).
    #[clap(long, env = "STATELESS_VALIDATOR_GENESIS_FILE")]
    pub genesis_file: Option<String>,

    /// Replay exactly the block numbers in this file (one per line; blank lines and lines
    /// starting with `#` are skipped, so a candidate-pool file works as is), then exit.
    /// Each block is fetched and validated on its own: the canonical chain is never touched,
    /// nothing is reported upstream, and blocks are not chained across heights in the local DB
    /// (each witness's pre-state root is still anchored to its parent header's `state_root`).
    /// A block that does not validate is recorded and the run goes on; the exit status is non-zero
    /// if any did. Use a fresh `--data-dir`.
    /// Needs `--genesis-file`, which then always overrides any genesis stored in the data dir,
    /// so a stale one cannot silently validate blocks past a hardfork it does not know.
    #[clap(
        long,
        env = "STATELESS_VALIDATOR_BLOCK_LIST",
        conflicts_with_all = ["start_block", "end_block", "report_validation_endpoint"],
        requires = "genesis_file",
    )]
    pub block_list: Option<PathBuf>,

    /// With `--block-list`: seconds allowed for fetching one block and its witness, and
    /// separately for validating it, before the block is recorded as timed out (default 300).
    /// The RPC client retries transport errors forever, so this is what lets a run end when an
    /// endpoint cannot serve a block; the one chain-head read before the first block is bounded
    /// by it too. At least 1: zero would time every block out on its first poll.
    #[clap(
        long,
        env = "STATELESS_VALIDATOR_BLOCK_LIST_TIMEOUT_SECS",
        requires = "block_list",
        default_value_t = 300,
        value_parser = clap::value_parser!(u64).range(1..),
    )]
    pub block_list_timeout_secs: u64,

    /// With `--block-list`: how many blocks to have in flight, fetching or validating (default:
    /// twice the physical cores, the validator pipeline's own in-flight window). At most one per
    /// physical core validates at a time, the pipeline's worker count. At least 1.
    #[clap(
        long,
        env = "STATELESS_VALIDATOR_BLOCK_LIST_CONCURRENCY",
        requires = "block_list",
        value_parser = clap::builder::RangedU64ValueParser::<usize>::new().range(1..),
    )]
    pub block_list_concurrency: Option<usize>,

    /// With `--block-list`: directory for `results.jsonl` (one line per block, in completion
    /// order) and `failed.txt` (the blocks that did not validate, in the input format, ready to
    /// be passed back as `--block-list`). Both are overwritten. Default: `--data-dir`.
    #[clap(long, env = "STATELESS_VALIDATOR_BLOCK_LIST_OUTPUT_DIR", requires = "block_list")]
    pub block_list_output_dir: Option<PathBuf>,

    /// Endpoint the validated chain `(anchor, validated]` is reported to, via
    /// `mega_setValidatedChain` (typically a replay-full node). If not provided, validation
    /// reporting is disabled.
    #[clap(long, env = "STATELESS_VALIDATOR_REPORT_VALIDATION_ENDPOINT")]
    pub report_validation_endpoint: Option<String>,

    /// Enable Prometheus metrics endpoint.
    /// When enabled, metrics are exposed at `http://0.0.0.0:<metrics-port>/metrics`.
    #[clap(long, env = "STATELESS_VALIDATOR_METRICS_ENABLED")]
    pub metrics_enabled: bool,

    /// Port for Prometheus metrics HTTP endpoint.
    #[clap(long, env = "STATELESS_VALIDATOR_METRICS_PORT", default_value_t = metrics::DEFAULT_METRICS_PORT)]
    pub metrics_port: u16,

    /// Maximum concurrent in-flight data-endpoint requests (blocks, headers, code, tx).
    /// Omit for unlimited.
    #[clap(long, env = "STATELESS_VALIDATOR_DATA_MAX_CONCURRENT_REQUESTS")]
    pub data_max_concurrent_requests: Option<usize>,

    /// Maximum concurrent in-flight RPC witness fetches, independent of the data cap. Omit
    /// for unlimited. Sizes the RPC witness path only; R2 GETs are capped separately by
    /// `--r2-max-concurrent-requests`.
    #[clap(long, env = "STATELESS_VALIDATOR_WITNESS_MAX_CONCURRENT_REQUESTS")]
    pub witness_max_concurrent_requests: Option<usize>,

    /// Maximum concurrent in-flight R2 witness GETs. Omit for unlimited. Deliberately
    /// separate from `--witness-max-concurrent-requests`: that one sizes what we ask of the
    /// RPC gateway, while R2 is a different service that tolerates far higher parallelism.
    /// Both apply, each to its own path.
    ///
    /// Against `--r2-custom-domain` this is what bounds the GETs multiplexed onto each HTTP/2
    /// connection, so keep the per-connection share (this value divided by
    /// `--r2-connections`) at or below the edge's per-connection stream limit (Cloudflare's
    /// is 100): above it the surplus queues inside the connection instead, where the wait is
    /// unobservable and still counts against the per-attempt timeout.
    #[clap(long, env = "STATELESS_VALIDATOR_R2_MAX_CONCURRENT_REQUESTS")]
    pub r2_max_concurrent_requests: Option<usize>,

    /// Fetcher caught-up poll interval (milliseconds). Also rate-limits `eth_blockNumber`.
    /// Lower values reduce tip-following lag at the cost of more RPC traffic when caught up.
    #[clap(long, env = "STATELESS_VALIDATOR_POLL_INTERVAL_MS")]
    pub poll_interval_ms: Option<u64>,

    /// Pipeline restart delay after a transient cycle error (milliseconds).
    #[clap(long, env = "STATELESS_VALIDATOR_ERROR_RESTART_DELAY_MS")]
    pub error_restart_delay_ms: Option<u64>,

    /// Safety margin below the remote tip: the fetcher will not spawn fetches for blocks
    /// `> chain_latest - tip_buffer`. Gives the upstream witness generator headroom to
    /// finish the very block we'd otherwise race it for. `0` disables the buffer. Defaults
    /// to `DEFAULT_TIP_BUFFER`.
    #[clap(long, env = "STATELESS_VALIDATOR_TIP_BUFFER")]
    pub tip_buffer: Option<u64>,

    /// Initial round-level RPC retry backoff (milliseconds). Applied after every provider in a
    /// round has failed; doubles each round up to `--rpc-max-backoff-ms`. With an R2 target
    /// configured this also paces R2 witness GET retries.
    #[clap(long, env = "STATELESS_VALIDATOR_RPC_INITIAL_BACKOFF_MS")]
    pub rpc_initial_backoff_ms: Option<u64>,

    /// Cap on round-level RPC retry backoff (milliseconds). With an R2 target configured this
    /// also caps R2 witness GET retry backoff.
    #[clap(long, env = "STATELESS_VALIDATOR_RPC_MAX_BACKOFF_MS")]
    pub rpc_max_backoff_ms: Option<u64>,

    /// Per-attempt RPC timeout (milliseconds). Must be ≥ 100ms. With an R2 target configured
    /// it also bounds each R2 witness GET and the whole R2 fast path per block — see
    /// [`R2WitnessClient::new`](crate::r2_witness::R2WitnessClient::new).
    #[clap(
        long,
        env = "STATELESS_VALIDATOR_RPC_PER_ATTEMPT_TIMEOUT_MS",
        value_parser = clap::value_parser!(u64).range(100..),
    )]
    pub rpc_per_attempt_timeout_ms: Option<u64>,

    /// Soft cap on rows retained in the canonical-chain table. Old rows are pruned inline
    /// when `advance_chain` exceeds this. Larger values bound the reorg-lookup window;
    /// smaller values reduce redb file growth. Defaults to `DEFAULT_MAX_CHAIN_LENGTH`
    /// (see `stateless_db::DEFAULT_MAX_CHAIN_LENGTH`).
    ///
    /// Must be ≥ 1: a value of 0 would wipe the canonical chain on every advance, forcing
    /// the pipeline to roll back to the anchor each round and loop forever.
    #[clap(
        long,
        env = "STATELESS_VALIDATOR_CANONICAL_CHAIN_MAX_LENGTH",
        value_parser = clap::value_parser!(u64).range(1..),
    )]
    pub canonical_chain_max_length: Option<u64>,

    /// Logging configuration.
    #[command(flatten)]
    pub log: LogArgs,
}

impl CommandLineArgs {
    /// [`Parser::try_parse_from`], then the flag rules clap's relations cannot express: what
    /// startup checks before it touches anything.
    pub fn try_parse_checked_from<I, T>(args: I) -> Result<Self, clap::Error>
    where
        I: IntoIterator<Item = T>,
        T: Into<std::ffi::OsString> + Clone,
    {
        let args = Self::try_parse_from(args)?;
        args.check_flag_values()?;
        Ok(args)
    }

    /// The rules that depend on a flag's value rather than its presence.
    ///
    /// clap counts a flag whose env var is set as given, whatever the value, so declaring
    /// `--force-anchor` as requiring `--start-block` (or conflicting with `--block-list`) would
    /// refuse `STATELESS_VALIDATOR_FORCE_ANCHOR=false`, which an env template shared across roles
    /// renders. Only a switch that is on needs `--start-block`; as that conflicts with
    /// `--block-list`, this also keeps the switch out of block-list runs.
    fn check_flag_values(&self) -> Result<(), clap::Error> {
        if self.force_anchor && self.start_block.is_none() {
            return Err(Self::command().error(
                ErrorKind::MissingRequiredArgument,
                "--force-anchor requires --start-block (and so cannot be used with --block-list)",
            ));
        }
        Ok(())
    }
}

/// Entry point for the validator binary.
///
/// Parses CLI args, initializes tracing and metrics, constructs the RPC client and
/// validator DB, loads or initializes the chain config, applies the anchor flags to the stored
/// validated chain ([`anchor::apply_startup_request`]), then hands off to
/// [`runner::run_with_signals`].
pub async fn run() -> Result<()> {
    let args = CommandLineArgs::try_parse_checked_from(std::env::args_os())
        .unwrap_or_else(|err| err.exit());
    let _log_guard = args.log.init_tracing()?;
    let start = std::time::Instant::now();

    info!(data_dir = %args.data_dir, "Data directory");
    info!(rpc_endpoints = ?args.rpc_endpoint, "RPC endpoints");
    info!(witness_endpoints = ?args.witness_endpoint, "Witness endpoints");
    if let Some(ref genesis_file) = args.genesis_file {
        info!(genesis_file, "Genesis file");
    }

    if args.metrics_enabled {
        let metrics_addr = std::net::SocketAddr::from(([0, 0, 0, 0], args.metrics_port));
        metrics::ValidatorMetrics::init(metrics_addr)?;
        info!(port = args.metrics_port, "Metrics enabled");
    } else {
        info!("Metrics disabled");
    }

    let work_dir = PathBuf::from(&args.data_dir);
    std::fs::create_dir_all(&work_dir)
        .map_err(|e| eyre::eyre!("Failed to create data dir {}: {e}", work_dir.display()))?;

    let rpc_defaults = RpcClientConfig::validator();
    let rpc_retry = BackoffPolicy {
        initial: override_ms(args.rpc_initial_backoff_ms, rpc_defaults.rpc_retry.initial),
        max: override_ms(args.rpc_max_backoff_ms, rpc_defaults.rpc_retry.max),
    };
    let per_attempt_timeout =
        override_ms(args.rpc_per_attempt_timeout_ms, rpc_defaults.per_attempt_timeout);
    let rpc_config = RpcClientConfig {
        data_max_concurrent_requests: args.data_max_concurrent_requests,
        witness_max_concurrent_requests: args.witness_max_concurrent_requests,
        rpc_retry,
        per_attempt_timeout,
        ..rpc_defaults
    }
    .with_metrics(Arc::new(metrics::ValidatorMetrics));
    let data_apis: Vec<&str> = args.rpc_endpoint.iter().map(String::as_str).collect();
    let witness_apis = witness_apis(&args)?;
    let r2_timeouts = stateless_r2::fetch::FetchTimeouts {
        per_attempt: per_attempt_timeout,
        connect: override_ms(
            args.r2_connect_timeout_ms,
            stateless_r2::fetch::DEFAULT_CONNECT_TIMEOUT,
        ),
    };
    // The whole R2 fast path per block gets one per-attempt timeout, permit wait included:
    // a healthy fetch is sub-second, and a stalling endpoint must not cost the block more
    // wall clock than a single upstream hop before the RPC chain takes over.
    let r2_witness = build_r2_transport(&args, r2_timeouts, rpc_config.rpc_retry)?
        .map(|transport| Arc::new(R2WitnessClient::new(transport, per_attempt_timeout)));
    let client = Arc::new(RpcClient::new_with_config(
        &data_apis,
        &witness_apis,
        rpc_config,
        args.report_validation_endpoint.as_deref(),
    )?);
    let validator_db = Arc::new(ValidatorDB::with_max_chain_length(
        work_dir.join(VALIDATOR_DB_FILENAME),
        args.canonical_chain_max_length.unwrap_or(stateless_db::DEFAULT_MAX_CHAIN_LENGTH),
    )?);
    let contract_cache =
        Arc::new(ContractCache::new(Arc::clone(&validator_db) as Arc<dyn ContractStore>));

    let chain_config =
        Arc::new(load_or_create_chain_config(&validator_db, args.genesis_file.as_deref())?);
    info!("Chain config loaded successfully");

    if let Some(list) = &args.block_list {
        let pipeline_defaults = stateless_core::PipelineConfig::default();
        let config = replay::ReplayConfig {
            concurrency: args
                .block_list_concurrency
                .unwrap_or_else(|| pipeline_defaults.fetcher_max_in_flight()),
            validate_concurrency: pipeline_defaults.concurrent_workers,
            block_timeout: Duration::from_secs(args.block_list_timeout_secs),
        };
        let output_dir = args.block_list_output_dir.as_deref().unwrap_or(&work_dir);

        let fetcher = Arc::new(ValidatorFetcher::new(client.clone(), r2_witness));
        let processor = Arc::new(ValidatorProcessor {
            chain_config,
            contract_cache,
            rpc_client: client.clone(),
        });
        let outcome = replay::run(list, output_dir, fetcher, processor, &config).await;
        info!(elapsed = ?start.elapsed(), "Block list replay finished");
        return outcome;
    }

    anchor::apply_startup_request(&client, &validator_db, args.start_block, args.force_anchor)
        .await?;

    // `#[non_exhaustive]` on `PipelineConfig` rules out the struct-update shorthand at the
    // crate boundary — mutate a default instance instead, which is the pattern the attribute
    // is designed around.
    let mut pipeline_config = stateless_core::PipelineConfig::default();
    pipeline_config.poll_interval =
        override_ms(args.poll_interval_ms, pipeline_config.poll_interval);
    pipeline_config.error_restart_delay =
        override_ms(args.error_restart_delay_ms, pipeline_config.error_restart_delay);
    pipeline_config.tip_buffer = args.tip_buffer.unwrap_or(DEFAULT_TIP_BUFFER);
    pipeline_config.sync_target = args.end_block;
    if let Some(end) = args.end_block {
        info!(end_block = end, "Validating up to end block, then stopping");
    }

    let result = runner::run_with_signals(
        client,
        r2_witness,
        validator_db,
        contract_cache,
        chain_config,
        pipeline_config,
    )
    .await;

    info!(elapsed = ?start.elapsed(), "Shutdown complete");
    result
}

/// Returns `ms.map(Duration::from_millis)` if `ms` is `Some`, else `default`.
///
/// Collapses the four `.map(Duration::from_millis).unwrap_or(default)` chains that
/// otherwise spread across the backoff + pipeline-config overrides.
fn override_ms(ms: Option<u64>, default: Duration) -> Duration {
    ms.map(Duration::from_millis).unwrap_or(default)
}

/// The RPC witness endpoints, which are always required.
///
/// Checked here rather than by clap's `required`, so the error names the env variable these
/// deployments are configured through and says why the flag is needed even when R2 is set up.
fn witness_apis(args: &CommandLineArgs) -> Result<Vec<&str>> {
    if args.witness_endpoint.is_empty() {
        return Err(eyre::eyre!(
            "--witness-endpoint is required (env STATELESS_VALIDATOR_WITNESS_ENDPOINT): it is \
             the witness path, and the fallback behind R2 when the --r2-* flags configure one"
        ));
    }
    Ok(args.witness_endpoint.iter().map(String::as_str).collect())
}

/// Builds the direct-from-R2 witness transport when the `--r2-*` flags configure a target, or
/// `None` when they configure nothing and witnesses come from the RPC chain alone.
///
/// The presence of a target is the whole switch. A half-configured target, a blank env line,
/// or a tuning flag with nothing to tune is rejected by name in [`validate_r2_flags`] rather
/// than read as "no R2 configured" and silently downgraded to the RPC path.
fn build_r2_transport(
    args: &CommandLineArgs,
    timeouts: stateless_r2::fetch::FetchTimeouts,
    retry: BackoffPolicy,
) -> Result<Option<R2WitnessTransport>> {
    // The one R2 flag whose value the shared rules never see, listed so that setting it with
    // no target is a named startup error rather than a silently dropped setting.
    let tuning =
        [R2TuningFlag::new("--r2-connect-timeout-ms", args.r2_connect_timeout_ms.is_some())];
    let config = validate_r2_flags(&r2_flags(args, &tuning))?;
    let transport = R2WitnessTransport::from_config(
        config,
        timeouts,
        retry,
        Arc::new(metrics::ValidatorMetrics),
    )?;
    let Some(transport) = transport else {
        info!(
            witness_endpoints = ?args.witness_endpoint,
            "Witness source: RPC only (no --r2-* target configured)"
        );
        return Ok(None);
    };
    // `--witness-max-concurrent-requests` capped R2 GETs before the two were split; alone it
    // now leaves R2 uncapped, which the fetcher cannot flag itself (no cap, no per-connection
    // share to compare against the edge's stream limit).
    if args.witness_max_concurrent_requests.is_some() && args.r2_max_concurrent_requests.is_none() {
        warn!(
            "--witness-max-concurrent-requests sizes only the RPC witness path; R2 GETs are \
             uncapped. Set --r2-max-concurrent-requests (env \
             STATELESS_VALIDATOR_R2_MAX_CONCURRENT_REQUESTS) to bound them."
        );
    }
    info!(
        target = transport.target_label(),
        origin = %transport.origin(),
        bucket = %args.r2_bucket.as_deref().unwrap_or("-"),
        cf_access = args.r2_access_client_id.is_some(),
        connections = transport.connections(),
        max_concurrent_requests = ?transport.max_concurrent_requests(),
        witness_endpoints = ?args.witness_endpoint,
        "Witness source: R2 first, --witness-endpoint chain as fallback"
    );
    Ok(Some(transport))
}

/// This binary's `--r2-*` flags, in the spellings its operators use.
fn r2_flags<'a>(args: &'a CommandLineArgs, tuning: &'a [R2TuningFlag<'a>]) -> R2Flags<'a> {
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

#[cfg(test)]
mod tests {
    use super::*;

    /// A loopback custom-domain target, the default shape for rules that are target-agnostic.
    const CUSTOM_DOMAIN_TARGET: &[&str] = &["--r2-custom-domain", "http://127.0.0.1:9000"];

    /// The signed S3 target: the endpoint plus its credential quad.
    const S3_TARGET: &[&str] = &[
        "--r2-endpoint",
        "https://acc.r2.cloudflarestorage.com",
        "--r2-bucket",
        "witness",
        "--r2-access-key-id",
        "key-id",
        "--r2-secret-access-key",
        "secret",
    ];

    /// Argv with both required endpoints, so a parse depends only on the flags under test.
    fn parse(extra: &[&str]) -> CommandLineArgs {
        let argv = [
            "stateless-validator",
            "--data-dir",
            "/tmp/x",
            "--rpc-endpoint",
            "http://rpc",
            "--witness-endpoint",
            "http://w",
        ];
        CommandLineArgs::try_parse_from(argv.iter().chain(extra)).expect("parses")
    }

    /// Runs the R2 rules from the path production takes, with fast transport parameters (no
    /// test here fetches anything).
    fn build(args: &CommandLineArgs) -> Result<Option<R2WitnessTransport>> {
        let timeouts = stateless_r2::fetch::FetchTimeouts {
            per_attempt: Duration::from_secs(1),
            connect: Duration::from_secs(1),
        };
        let retry =
            BackoffPolicy { initial: Duration::from_millis(1), max: Duration::from_millis(1) };
        build_r2_transport(args, timeouts, retry)
    }

    /// The presence of a target is the whole switch. No `--r2-*` flag at all is the ordinary
    /// RPC-only deployment and must build nothing, without being an error; either target
    /// builds a transport, and the transport reports which one it is.
    #[test]
    fn a_configured_target_is_the_only_switch() {
        let _guard = stateless_test_utils::env::env_lock();

        assert!(build(&parse(&[])).expect("no R2 flags is a valid configuration").is_none());

        for (target, label) in [(CUSTOM_DOMAIN_TARGET, "custom_domain"), (S3_TARGET, "s3")] {
            let transport = build(&parse(target))
                .expect("a configured target builds")
                .expect("a configured target is not None");
            assert_eq!(transport.target_label(), label);
        }
    }

    /// The two concurrency caps size different services, so the R2 one must be what reaches
    /// the R2 transport even with both set. The cap travels on the verdict, so this pins the
    /// one line that feeds it — the count flag in `r2_flags` — by value, on both target arms
    /// plus the uncapped default.
    #[test]
    fn the_r2_cap_not_the_rpc_one_reaches_the_transport() {
        let _guard = stateless_test_utils::env::env_lock();

        for target in [CUSTOM_DOMAIN_TARGET, S3_TARGET] {
            let both: Vec<&str> = target
                .iter()
                .copied()
                .chain(["--witness-max-concurrent-requests", "16"])
                .chain(["--r2-max-concurrent-requests", "48"])
                .collect();
            let capped = build(&parse(&both)).unwrap().expect("a configured target is not None");
            assert_eq!(capped.max_concurrent_requests(), Some(48), "{target:?}");

            // The pre-split spelling alone no longer caps R2 — it warns and builds uncapped,
            // rather than being refused as it was when R2 had no fallback to warn towards.
            let old_spelling: Vec<&str> =
                target.iter().copied().chain(["--witness-max-concurrent-requests", "16"]).collect();
            let stale = build(&parse(&old_spelling))
                .expect("the old spelling alone still builds")
                .expect("a configured target is not None");
            assert_eq!(stale.max_concurrent_requests(), None, "{target:?}");
        }
    }

    /// The R2 flags are validated on every startup, so a tuning flag with no target to tune is
    /// named rather than read as "no R2 configured" and silently dropped. Blank values are the
    /// other diagnostic this buys; the rules' own tests pin their wording.
    #[test]
    fn r2_flags_are_validated_even_with_no_target_configured() {
        let _guard = stateless_test_utils::env::env_lock();

        let orphan = build(&parse(&["--r2-max-concurrent-requests", "48"]))
            .expect_err("a tuning flag with no target must be named");
        assert!(orphan.to_string().contains("--r2-max-concurrent-requests"), "{orphan}");
    }

    /// The RPC witness chain is required whether or not R2 is configured: without R2 it is the
    /// only witness path, and with R2 it is the fallback every failure lands on.
    #[test]
    fn witness_endpoints_are_always_required() {
        let _guard = stateless_test_utils::env::env_lock();

        let argv = ["stateless-validator", "--data-dir", "/tmp/x", "--rpc-endpoint", "http://rpc"];
        let without = CommandLineArgs::try_parse_from(argv.iter().chain(CUSTOM_DOMAIN_TARGET))
            .expect("parses; the requirement is enforced after parsing, by name");
        let err = witness_apis(&without).expect_err("R2 does not replace the witness chain");
        assert!(err.to_string().contains("--witness-endpoint"), "{err}");
        assert!(err.to_string().contains("STATELESS_VALIDATOR_WITNESS_ENDPOINT"), "{err}");

        assert_eq!(witness_apis(&parse(&[])).unwrap(), ["http://w"]);
    }

    /// Persisting only `{"config": <object>}` drops non-`alloy_genesis` top-level shapes like
    /// `"alloc": []` (as well as large unused `alloc` maps) so `GENESIS_CONFIG` stays compact and
    /// rollback-compatible with `alloy_genesis::Genesis` (`#[serde(default)]`).
    #[test]
    fn load_or_create_chain_config_normalizes_persisted_genesis_json() {
        let (dir, store) = crate::test_support::temp_store();
        let raw_path = stateless_test_utils::fixtures::TestFixtures::mainnet_shared()
            .data_dir
            .join("genesis.json");
        let raw_doc: serde_json::Value =
            serde_json::from_slice(&std::fs::read(&raw_path).unwrap()).unwrap();
        let expected_config_json = raw_doc["config"].clone();
        let expected = stateless_test_utils::fixtures::TestFixtures::mainnet_shared()
            .load_chain_config()
            .unwrap();

        let genesis_with_array_alloc = serde_json::json!({
            "config": expected_config_json,
            "nonce": "0x0",
            "gasLimit": "0x77359400",
            "alloc": [],
        });
        let input_path = dir.path().join("genesis-array-alloc.json");
        std::fs::write(&input_path, serde_json::to_vec(&genesis_with_array_alloc).unwrap())
            .unwrap();

        let loaded =
            load_or_create_chain_config(&store, Some(input_path.to_str().unwrap())).unwrap();
        assert_eq!(loaded, expected);

        let stored_bytes = store.load_genesis().unwrap().expect("genesis persisted");
        let stored_doc: serde_json::Value = serde_json::from_slice(&stored_bytes).unwrap();
        let stored_obj = stored_doc.as_object().expect("stored genesis is a JSON object");
        assert_eq!(
            stored_obj.keys().map(String::as_str).collect::<Vec<_>>(),
            vec!["config"],
            "persisted GENESIS_CONFIG must contain only the `config` key"
        );
        assert_eq!(stored_obj["config"], expected_config_json);

        // Reloading from DB parses identically through `ChainConfig::from_genesis_json`.
        assert_eq!(ChainConfig::from_genesis_json(&stored_bytes).unwrap(), expected);
        assert_eq!(load_or_create_chain_config(&store, None).unwrap(), expected);
    }

    #[test]
    fn normalize_genesis_json_rejects_missing_non_object_or_duplicate_config() {
        for invalid in [
            r#"{}"#,
            r#"{"alloc": {}}"#,
            r#"{"config": null}"#,
            r#"{"config": []}"#,
            r#"{"config": 42}"#,
            r#"{"config": "bad"}"#,
            r#"{"config": {}, "config": {}}"#,
            r#"[]"#,
            r#"{"config": {}, "alloc": [invalid}"#,
        ] {
            assert!(
                normalize_genesis_json(invalid.as_bytes()).is_err(),
                "expected normalize_genesis_json to reject: {invalid}",
            );
        }
    }
}
