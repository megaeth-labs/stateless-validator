//! App lifecycle: CLI parsing, tracing/metrics setup, DB construction, and handoff to workers.
use std::{path::PathBuf, sync::Arc, time::Duration};

use alloy_genesis::Genesis;
use alloy_primitives::BlockHash;
use clap::{CommandFactory, Parser, error::ErrorKind};
use eyre::Result;
use stateless_common::{
    BackoffPolicy, R2WitnessTransport, RedactedSecret, RpcClient, RpcClientConfig,
    logging::LogArgs, validate_r2_args,
};
use stateless_core::{ContractStore, chain_spec::ChainSpec};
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
pub const VALIDATOR_DB_FILENAME: &str = "validator.redb";
const DEFAULT_TIP_BUFFER: u64 = 3;
pub fn load_or_create_chain_spec(
    db: &ValidatorDB,
    genesis_file: Option<&str>,
) -> Result<ChainSpec> {
    let g = match genesis_file {
        Some(p) => {
            info!(path = p, "Loading genesis from file");
            let g: Genesis = serde_json::from_str(&std::fs::read_to_string(p)?)?;
            db.store_genesis(&g)?;
            g
        }
        None => {
            info!("Loading genesis from database");
            db.load_genesis()?.ok_or_else(|| {
                eyre::eyre!("No genesis config found. Please provide --genesis-file on first run.")
            })?
        }
    };
    Ok(ChainSpec::from_genesis(g))
}
#[derive(Parser, Debug)]
#[clap(author, version, about, long_about = None)]
pub struct CommandLineArgs {
    #[clap(long, env = "STATELESS_VALIDATOR_DATA_DIR")]
    pub data_dir: String,
    #[clap(long, env = "STATELESS_VALIDATOR_RPC_ENDPOINT", required = true, value_delimiter = ',', action = clap::ArgAction::Append)]
    pub rpc_endpoint: Vec<String>,
    #[clap(long, env = "STATELESS_VALIDATOR_WITNESS_ENDPOINT", value_delimiter = ',', action = clap::ArgAction::Append)]
    pub witness_endpoint: Vec<String>,
    #[clap(long, env = "STATELESS_VALIDATOR_R2_ENDPOINT")]
    pub r2_endpoint: Option<String>,
    #[clap(long, env = "STATELESS_VALIDATOR_R2_CUSTOM_DOMAIN")]
    pub r2_custom_domain: Option<String>,
    #[clap(long, env = "STATELESS_VALIDATOR_R2_ACCESS_CLIENT_ID", hide_env_values = true)]
    pub r2_access_client_id: Option<RedactedSecret>,
    #[clap(long, env = "STATELESS_VALIDATOR_R2_ACCESS_CLIENT_SECRET", hide_env_values = true)]
    pub r2_access_client_secret: Option<RedactedSecret>,
    #[clap(long, env = "STATELESS_VALIDATOR_R2_BUCKET")]
    pub r2_bucket: Option<String>,
    #[clap(long, env = "STATELESS_VALIDATOR_R2_ACCESS_KEY_ID")]
    pub r2_access_key_id: Option<String>,
    #[clap(long, env = "STATELESS_VALIDATOR_R2_SECRET_ACCESS_KEY", hide_env_values = true)]
    pub r2_secret_access_key: Option<RedactedSecret>,
    #[clap(long, env = "STATELESS_VALIDATOR_R2_CONNECT_TIMEOUT_MS", value_parser = clap::value_parser!(u64).range(100..))]
    pub r2_connect_timeout_ms: Option<u64>,
    #[clap(long, env = "STATELESS_VALIDATOR_R2_CONNECTIONS")]
    pub r2_connections: Option<String>,
    #[clap(long, env = "STATELESS_VALIDATOR_END_BLOCK")]
    pub end_block: Option<u64>,
    #[clap(long, env = "STATELESS_VALIDATOR_START_BLOCK")]
    pub start_block: Option<BlockHash>,
    #[clap(long, env = "STATELESS_VALIDATOR_FORCE_ANCHOR")]
    pub force_anchor: bool,
    #[clap(long, env = "STATELESS_VALIDATOR_GENESIS_FILE")]
    pub genesis_file: Option<String>,
    #[clap(long, env = "STATELESS_VALIDATOR_BLOCK_LIST", conflicts_with_all = ["start_block", "end_block", "report_validation_endpoint"], requires = "genesis_file")]
    pub block_list: Option<PathBuf>,
    #[clap(long, env = "STATELESS_VALIDATOR_BLOCK_LIST_TIMEOUT_SECS", requires = "block_list", default_value_t = 300, value_parser = clap::value_parser!(u64).range(1..))]
    pub block_list_timeout_secs: u64,
    #[clap(long, env = "STATELESS_VALIDATOR_BLOCK_LIST_CONCURRENCY", requires = "block_list", value_parser = clap::builder::RangedU64ValueParser::<usize>::new().range(1..))]
    pub block_list_concurrency: Option<usize>,
    #[clap(long, env = "STATELESS_VALIDATOR_BLOCK_LIST_OUTPUT_DIR", requires = "block_list")]
    pub block_list_output_dir: Option<PathBuf>,
    #[clap(long, env = "STATELESS_VALIDATOR_REPORT_VALIDATION_ENDPOINT")]
    pub report_validation_endpoint: Option<String>,
    #[clap(long, env = "STATELESS_VALIDATOR_METRICS_ENABLED")]
    pub metrics_enabled: bool,
    #[clap(long, env = "STATELESS_VALIDATOR_METRICS_PORT", default_value_t = metrics::DEFAULT_METRICS_PORT)]
    pub metrics_port: u16,
    #[clap(long, env = "STATELESS_VALIDATOR_DATA_MAX_CONCURRENT_REQUESTS")]
    pub data_max_concurrent_requests: Option<usize>,
    #[clap(long, env = "STATELESS_VALIDATOR_WITNESS_MAX_CONCURRENT_REQUESTS")]
    pub witness_max_concurrent_requests: Option<usize>,
    #[clap(long, env = "STATELESS_VALIDATOR_R2_MAX_CONCURRENT_REQUESTS")]
    pub r2_max_concurrent_requests: Option<usize>,
    #[clap(long, env = "STATELESS_VALIDATOR_POLL_INTERVAL_MS")]
    pub poll_interval_ms: Option<u64>,
    #[clap(long, env = "STATELESS_VALIDATOR_ERROR_RESTART_DELAY_MS")]
    pub error_restart_delay_ms: Option<u64>,
    #[clap(long, env = "STATELESS_VALIDATOR_TIP_BUFFER")]
    pub tip_buffer: Option<u64>,
    #[clap(long, env = "STATELESS_VALIDATOR_RPC_INITIAL_BACKOFF_MS")]
    pub rpc_initial_backoff_ms: Option<u64>,
    #[clap(long, env = "STATELESS_VALIDATOR_RPC_MAX_BACKOFF_MS")]
    pub rpc_max_backoff_ms: Option<u64>,
    #[clap(long, env = "STATELESS_VALIDATOR_RPC_PER_ATTEMPT_TIMEOUT_MS", value_parser = clap::value_parser!(u64).range(100..))]
    pub rpc_per_attempt_timeout_ms: Option<u64>,
    #[clap(long, env = "STATELESS_VALIDATOR_CANONICAL_CHAIN_MAX_LENGTH", value_parser = clap::value_parser!(u64).range(1..))]
    pub canonical_chain_max_length: Option<u64>,
    #[command(flatten)]
    pub log: LogArgs,
}
impl CommandLineArgs {
    pub fn try_parse_checked_from<I, T>(args: I) -> Result<Self, clap::Error>
    where
        I: IntoIterator<Item = T>,
        T: Into<std::ffi::OsString> + Clone,
    {
        let args = Self::try_parse_from(args)?;
        if args.force_anchor && args.start_block.is_none() {
            return Err(Self::command().error(
                ErrorKind::MissingRequiredArgument,
                "--force-anchor requires --start-block (and so cannot be used with --block-list)",
            ));
        }
        Ok(args)
    }
}
pub async fn run() -> Result<()> {
    let args =
        CommandLineArgs::try_parse_checked_from(std::env::args_os()).unwrap_or_else(|e| e.exit());
    let _log = args.log.init_tracing()?;
    let start = std::time::Instant::now();
    info!(data_dir = %args.data_dir, rpc_endpoints = ?args.rpc_endpoint, witness_endpoints = ?args.witness_endpoint, "Starting stateless-validator");
    if args.metrics_enabled {
        metrics::ValidatorMetrics::init(std::net::SocketAddr::from((
            [0, 0, 0, 0],
            args.metrics_port,
        )))?;
        info!(port = args.metrics_port, "Metrics enabled");
    }
    let work_dir = PathBuf::from(&args.data_dir);
    std::fs::create_dir_all(&work_dir)
        .map_err(|e| eyre::eyre!("Failed to create data dir {}: {e}", work_dir.display()))?;
    let def = RpcClientConfig::validator();
    let per_attempt = override_ms(args.rpc_per_attempt_timeout_ms, def.per_attempt_timeout);
    let rpc_cfg = RpcClientConfig {
        data_max_concurrent_requests: args.data_max_concurrent_requests,
        witness_max_concurrent_requests: args.witness_max_concurrent_requests,
        rpc_retry: BackoffPolicy {
            initial: override_ms(args.rpc_initial_backoff_ms, def.rpc_retry.initial),
            max: override_ms(args.rpc_max_backoff_ms, def.rpc_retry.max),
        },
        per_attempt_timeout: per_attempt,
        ..def
    }
    .with_metrics(Arc::new(metrics::ValidatorMetrics));
    let (data_apis, witness_apis) =
        (args.rpc_endpoint.iter().map(String::as_str).collect::<Vec<_>>(), witness_apis(&args)?);
    let r2_to = stateless_r2::fetch::FetchTimeouts {
        per_attempt,
        connect: override_ms(
            args.r2_connect_timeout_ms,
            stateless_r2::fetch::DEFAULT_CONNECT_TIMEOUT,
        ),
    };
    let r2 = build_r2_transport(&args, r2_to, rpc_cfg.rpc_retry)?
        .map(|t| Arc::new(R2WitnessClient::new(t, per_attempt)));
    let client = Arc::new(RpcClient::new_with_config(
        &data_apis,
        &witness_apis,
        rpc_cfg,
        args.report_validation_endpoint.as_deref(),
    )?);
    let db = Arc::new(ValidatorDB::with_max_chain_length(
        work_dir.join(VALIDATOR_DB_FILENAME),
        args.canonical_chain_max_length.unwrap_or(stateless_db::DEFAULT_MAX_CHAIN_LENGTH),
    )?);
    let cache = Arc::new(ContractCache::new(Arc::clone(&db) as Arc<dyn ContractStore>));
    let spec = Arc::new(load_or_create_chain_spec(&db, args.genesis_file.as_deref())?);
    let workers = std::thread::available_parallelism().map_or(1, usize::from);
    if let Some(list) = &args.block_list {
        let cfg = replay::ReplayConfig {
            concurrency: args.block_list_concurrency.unwrap_or(workers * 2),
            validate_concurrency: workers,
            block_timeout: Duration::from_secs(args.block_list_timeout_secs),
        };
        let out = replay::run(
            list,
            args.block_list_output_dir.as_deref().unwrap_or(&work_dir),
            Arc::new(ValidatorFetcher::new(client.clone(), r2)),
            Arc::new(ValidatorProcessor {
                chain_spec: spec,
                contract_cache: cache,
                rpc_client: client,
            }),
            &cfg,
        )
        .await;
        info!(elapsed = ?start.elapsed(), "Block list replay finished");
        return out;
    }
    anchor::apply_startup_request(&client, &db, args.start_block, args.force_anchor).await?;
    let mut pcfg = stateless_core::PipelineConfig::default();
    (
        pcfg.concurrent_workers,
        pcfg.in_flight_multiplier,
        pcfg.poll_interval,
        pcfg.error_restart_delay,
        pcfg.tip_buffer,
        pcfg.sync_target,
    ) = (
        workers,
        1,
        override_ms(args.poll_interval_ms, pcfg.poll_interval),
        override_ms(args.error_restart_delay_ms, pcfg.error_restart_delay),
        args.tip_buffer.unwrap_or(DEFAULT_TIP_BUFFER),
        args.end_block,
    );
    let res = runner::run_with_signals(client, r2, db, cache, spec, pcfg).await;
    info!(elapsed = ?start.elapsed(), "Shutdown complete");
    res
}
fn override_ms(ms: Option<u64>, default: Duration) -> Duration {
    ms.map_or(default, Duration::from_millis)
}
fn witness_apis(args: &CommandLineArgs) -> Result<Vec<&str>> {
    if args.witness_endpoint.is_empty() {
        return Err(eyre::eyre!(
            "--witness-endpoint is required (env STATELESS_VALIDATOR_WITNESS_ENDPOINT): witness path and R2 fallback"
        ));
    }
    Ok(args.witness_endpoint.iter().map(String::as_str).collect())
}
fn build_r2_transport(
    args: &CommandLineArgs,
    timeouts: stateless_r2::fetch::FetchTimeouts,
    retry: BackoffPolicy,
) -> Result<Option<R2WitnessTransport>> {
    let cfg =
        validate_r2_args!(args, ("--r2-connect-timeout-ms", args.r2_connect_timeout_ms.is_some()))?;
    let Some(tr) =
        R2WitnessTransport::from_config(cfg, timeouts, retry, Arc::new(metrics::ValidatorMetrics))?
    else {
        info!(witness_endpoints = ?args.witness_endpoint, "Witness source: RPC only");
        return Ok(None);
    };
    if args.witness_max_concurrent_requests.is_some() && args.r2_max_concurrent_requests.is_none() {
        warn!(
            "--witness-max-concurrent-requests sizes only RPC; set --r2-max-concurrent-requests to bound R2 GETs."
        );
    }
    info!(target = tr.target_label(), origin = %tr.origin(), connections = tr.connections(), max_concurrent_requests = ?tr.max_concurrent_requests(), "Witness source: R2 first, --witness-endpoint fallback");
    Ok(Some(tr))
}

#[cfg(test)]
mod tests {
    use super::*;
    const CUSTOM: &[&str] = &["--r2-custom-domain", "http://127.0.0.1:9000"];
    const S3: &[&str] = &[
        "--r2-endpoint",
        "https://acc.r2.cloudflarestorage.com",
        "--r2-bucket",
        "witness",
        "--r2-access-key-id",
        "key-id",
        "--r2-secret-access-key",
        "secret",
    ];
    fn parse(extra: &[&str]) -> CommandLineArgs {
        let base = [
            "stateless-validator",
            "--data-dir",
            "/tmp/x",
            "--rpc-endpoint",
            "http://rpc",
            "--witness-endpoint",
            "http://w",
        ];
        CommandLineArgs::try_parse_from(base.iter().chain(extra)).unwrap()
    }
    fn build(args: &CommandLineArgs) -> Result<Option<R2WitnessTransport>> {
        build_r2_transport(
            args,
            stateless_r2::fetch::FetchTimeouts {
                per_attempt: Duration::from_secs(1),
                connect: Duration::from_secs(1),
            },
            BackoffPolicy { initial: Duration::from_millis(1), max: Duration::from_millis(1) },
        )
    }
    #[test]
    fn r2_target_caps_validation_and_required_witness_endpoints() {
        let _guard = stateless_test_utils::env::env_lock();
        assert!(build(&parse(&[])).unwrap().is_none());
        for (target, label) in [(CUSTOM, "custom_domain"), (S3, "s3")] {
            assert_eq!(build(&parse(target)).unwrap().unwrap().target_label(), label);
            let both = [
                target,
                &["--witness-max-concurrent-requests", "16", "--r2-max-concurrent-requests", "48"],
            ]
            .concat();
            assert_eq!(build(&parse(&both)).unwrap().unwrap().max_concurrent_requests(), Some(48));
            let old = [target, &["--witness-max-concurrent-requests", "16"]].concat();
            assert_eq!(build(&parse(&old)).unwrap().unwrap().max_concurrent_requests(), None);
        }
        assert!(
            build(&parse(&["--r2-max-concurrent-requests", "48"]))
                .unwrap_err()
                .to_string()
                .contains("--r2-max-concurrent-requests")
        );
        let without = CommandLineArgs::try_parse_from(
            ["stateless-validator", "--data-dir", "/tmp/x", "--rpc-endpoint", "http://rpc"]
                .iter()
                .chain(CUSTOM),
        )
        .unwrap();
        let err = witness_apis(&without).unwrap_err().to_string();
        assert!(
            err.contains("--witness-endpoint") &&
                err.contains("STATELESS_VALIDATOR_WITNESS_ENDPOINT")
        );
        assert_eq!(witness_apis(&parse(&[])).unwrap(), ["http://w"]);
    }
}
