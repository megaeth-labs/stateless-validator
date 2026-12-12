//! Command-line arguments, defaults, and startup flag validation for `debug-trace-server`.
use std::net::SocketAddr;

use clap::Parser;
use eyre::Result;
use stateless_common::{R2Config, RedactedSecret, logging::LogArgs, validate_r2_args};

use crate::{
    block_data_cache::DEFAULT_BLOCK_DATA_CACHE_MAX_BYTES,
    data_provider, metrics,
    response_cache::DEFAULT_RESPONSE_CACHE_ESTIMATED_ITEMS,
    rpc::{admission, middleware as rpc_middleware},
};
#[derive(Parser, Debug)]
#[clap(name = "debug-trace-server", version, about = "Debug/Trace RPC Server")]
pub(crate) struct Args {
    #[clap(long, env = "DEBUG_TRACE_SERVER_ADDR", default_value = "0.0.0.0:8545")]
    pub(crate) addr: String,
    #[clap(long, env = "DEBUG_TRACE_SERVER_RPC_ENDPOINT", required = true, value_delimiter = ',', action = clap::ArgAction::Append)]
    pub(crate) rpc_endpoint: Vec<String>,
    #[clap(long, env = "DEBUG_TRACE_SERVER_WITNESS_ENDPOINT", required_unless_present = "witness_generator_endpoint", value_delimiter = ',', action = clap::ArgAction::Append)]
    pub(crate) witness_endpoint: Vec<String>,
    #[clap(long, env = "DEBUG_TRACE_SERVER_WITNESS_GENERATOR_ENDPOINT")]
    pub(crate) witness_generator_endpoint: Option<String>,
    #[clap(long, env = "DEBUG_TRACE_SERVER_METRICS_ENABLED")]
    pub(crate) metrics_enabled: bool,
    #[clap(long, env = "DEBUG_TRACE_SERVER_METRICS_PORT", default_value_t = metrics::DEFAULT_METRICS_PORT)]
    pub(crate) metrics_port: u16,
    #[clap(long, env = "DEBUG_TRACE_SERVER_GENESIS_FILE")]
    pub(crate) genesis_file: Option<String>,
    #[clap(long, env = "DEBUG_TRACE_SERVER_DATA_DIR")]
    pub(crate) data_dir: Option<String>,
    #[clap(long, env = "DEBUG_TRACE_SERVER_START_BLOCK")]
    pub(crate) start_block: Option<String>,
    #[clap(long, env = "DEBUG_TRACE_SERVER_WITNESS_TIMEOUT", default_value_t = data_provider::DEFAULT_WITNESS_TIMEOUT_SECS)]
    pub(crate) witness_timeout: u64,
    #[clap(long, env = "DEBUG_TRACE_SERVER_BLOCK_FETCH_TIMEOUT_SECS", default_value_t = data_provider::DEFAULT_BLOCK_FETCH_TIMEOUT_SECS)]
    pub(crate) block_fetch_timeout: u64,
    #[clap(long, env = "DEBUG_TRACE_SERVER_RESPONSE_CACHE_MAX_SIZE", default_value = "1GB", value_parser = parse_size)]
    pub(crate) response_cache_max_size: u64,
    #[clap(long, env = "DEBUG_TRACE_SERVER_RESPONSE_CACHE_DISABLED")]
    pub(crate) response_cache_disabled: bool,
    #[clap(long, env = "DEBUG_TRACE_SERVER_RESPONSE_COMPRESSION_DISABLED")]
    pub(crate) response_compression_disabled: bool,
    #[clap(long, env = "DEBUG_TRACE_SERVER_BATCH_ITEM_CONCURRENCY", default_value_t = rpc_middleware::DEFAULT_BATCH_ITEM_CONCURRENCY, value_parser = clap::value_parser!(u32).range(1..))]
    pub(crate) batch_item_concurrency: u32,
    #[clap(long, env = "DEBUG_TRACE_SERVER_ADMISSION_MAX_CONCURRENT", default_value_t = 640, value_parser = clap::value_parser!(u64).range(1..))]
    pub(crate) admission_max_concurrent: u64,
    #[clap(long, env = "DEBUG_TRACE_SERVER_ADMISSION_MAX_QUEUE", default_value_t = 8192)]
    pub(crate) admission_max_queue: u64,
    #[clap(long, env = "DEBUG_TRACE_SERVER_ADMISSION_HEAVY_MAX_CONCURRENT", default_value_t = 8, value_parser = clap::value_parser!(u64).range(1..))]
    pub(crate) admission_heavy_max_concurrent: u64,
    #[clap(long, env = "DEBUG_TRACE_SERVER_ADMISSION_DISABLED")]
    pub(crate) admission_disabled: bool,
    #[clap(long, env = "DEBUG_TRACE_SERVER_MAX_RESPONSE_SIZE", default_value = "256MB", value_parser = parse_size)]
    pub(crate) max_response_size: u64,
    #[clap(long, env = "DEBUG_TRACE_SERVER_MAX_BATCH_RESPONSE_SIZE", default_value = "1GB", value_parser = parse_size)]
    pub(crate) max_batch_response_size: u64,
    #[clap(long, env = "DEBUG_TRACE_SERVER_ADMIN_ADDR")]
    pub(crate) admin_addr: Option<String>,
    #[clap(long, env = "DEBUG_TRACE_SERVER_RESPONSE_CACHE_ESTIMATED_ITEMS", default_value_t = DEFAULT_RESPONSE_CACHE_ESTIMATED_ITEMS as u64, value_parser = clap::value_parser!(u64).range(1..))]
    pub(crate) response_cache_estimated_items: u64,
    #[clap(long, env = "DEBUG_TRACE_SERVER_CANONICAL_HASH_MEMO_CAPACITY", default_value_t = data_provider::DEFAULT_CANONICAL_HASH_MEMO_CAPACITY, value_parser = clap::value_parser!(u64).range(1..))]
    pub(crate) canonical_hash_memo_capacity: u64,
    #[clap(long, env = "DEBUG_TRACE_SERVER_BLOCK_DATA_CACHE_MAX_SIZE", default_value_t = DEFAULT_BLOCK_DATA_CACHE_MAX_BYTES, value_parser = parse_size)]
    pub(crate) block_data_cache_max_size: u64,
    #[clap(long, env = "DEBUG_TRACE_SERVER_BLOCKS_TO_KEEP", default_value_t = 1000)]
    pub(crate) blocks_to_keep: u64,
    #[clap(long, env = "DEBUG_TRACE_SERVER_DB_MAX_SIZE", default_value = "0", value_parser = parse_size)]
    pub(crate) db_max_size: u64,
    #[clap(long, env = "DEBUG_TRACE_SERVER_PRUNER_INTERVAL_SECS", default_value_t = 300)]
    pub(crate) pruner_interval_secs: u64,
    #[clap(long, env = "DEBUG_TRACE_SERVER_SIZE_PRUNE_MIN_RETAIN", default_value_t = 256)]
    pub(crate) size_prune_min_retain: u64,
    #[clap(long, env = "DEBUG_TRACE_SERVER_DATA_MAX_CONCURRENT_REQUESTS")]
    pub(crate) data_max_concurrent_requests: Option<usize>,
    #[clap(long, env = "DEBUG_TRACE_SERVER_WITNESS_MAX_CONCURRENT_REQUESTS")]
    pub(crate) witness_max_concurrent_requests: Option<usize>,
    #[clap(long, env = "DEBUG_TRACE_SERVER_WITNESS_LOCAL_WINDOW", default_value_t = data_provider::DEFAULT_WITNESS_LOCAL_WINDOW)]
    pub(crate) witness_local_window: u64,
    #[clap(long, env = "DEBUG_TRACE_SERVER_WITNESS_OLD_BLOCK_TIMEOUT")]
    pub(crate) witness_old_block_timeout: Option<u64>,
    #[clap(long, env = "DEBUG_TRACE_SERVER_R2_ENDPOINT")]
    pub(crate) r2_endpoint: Option<String>,
    #[clap(long, env = "DEBUG_TRACE_SERVER_R2_CUSTOM_DOMAIN")]
    pub(crate) r2_custom_domain: Option<String>,
    #[clap(long, env = "DEBUG_TRACE_SERVER_R2_ACCESS_CLIENT_ID", hide_env_values = true)]
    pub(crate) r2_access_client_id: Option<RedactedSecret>,
    #[clap(long, env = "DEBUG_TRACE_SERVER_R2_ACCESS_CLIENT_SECRET", hide_env_values = true)]
    pub(crate) r2_access_client_secret: Option<RedactedSecret>,
    #[clap(long, env = "DEBUG_TRACE_SERVER_R2_BUCKET")]
    pub(crate) r2_bucket: Option<String>,
    #[clap(long, env = "DEBUG_TRACE_SERVER_R2_ACCESS_KEY_ID")]
    pub(crate) r2_access_key_id: Option<String>,
    #[clap(long, env = "DEBUG_TRACE_SERVER_R2_SECRET_ACCESS_KEY", hide_env_values = true)]
    pub(crate) r2_secret_access_key: Option<RedactedSecret>,
    #[clap(long, env = "DEBUG_TRACE_SERVER_R2_CONNECT_TIMEOUT_MS", value_parser = clap::value_parser!(u64).range(100..))]
    pub(crate) r2_connect_timeout_ms: Option<u64>,
    #[clap(long, env = "DEBUG_TRACE_SERVER_R2_MAX_CONCURRENT_REQUESTS")]
    pub(crate) r2_max_concurrent_requests: Option<usize>,
    #[clap(long, env = "DEBUG_TRACE_SERVER_R2_CONNECTIONS")]
    pub(crate) r2_connections: Option<String>,
    #[clap(long, env = "DEBUG_TRACE_SERVER_TIP_BUFFER", default_value_t = 2)]
    pub(crate) tip_buffer: u64,
    #[clap(long, env = "DEBUG_TRACE_SERVER_RPC_PER_ATTEMPT_TIMEOUT_MS", value_parser = clap::value_parser!(u64).range(100..))]
    pub(crate) rpc_per_attempt_timeout_ms: Option<u64>,
    #[command(flatten)]
    pub(crate) log: LogArgs,
}
pub(crate) const MAX_REQUEST_BODY_SIZE: u32 = 10 * 1024 * 1024;
const RESPONSE_ENVELOPE_HEADROOM: u64 = MAX_REQUEST_BODY_SIZE as u64 + 1024;
fn parse_size(s: &str) -> Result<u64, String> {
    let upper = s.trim().to_uppercase();
    let (num, mul) = upper
        .strip_suffix("GB")
        .map(|n| (n, 1024u64.pow(3)))
        .or_else(|| upper.strip_suffix("MB").map(|n| (n, 1024u64.pow(2))))
        .or_else(|| upper.strip_suffix("KB").map(|n| (n, 1024u64)))
        .unwrap_or((upper.as_str(), 1));
    let val: u64 = num.trim().parse().map_err(|e| format!("invalid size '{s}': {e}"))?;
    val.checked_mul(mul).ok_or_else(|| format!("size overflow: '{s}'"))
}
pub(crate) fn old_block_witness_timeout_secs(args: &Args) -> u64 {
    args.witness_old_block_timeout.unwrap_or(args.witness_timeout).min(args.witness_timeout)
}
pub(crate) fn witness_endpoint_chain(args: &Args) -> Vec<&str> {
    args.witness_generator_endpoint
        .as_deref()
        .into_iter()
        .chain(args.witness_endpoint.iter().map(String::as_str))
        .collect()
}
pub(crate) fn validate_args(args: &Args) -> Result<R2Config> {
    if args.data_dir.is_some() && args.tip_buffer >= args.blocks_to_keep {
        eyre::bail!(
            "--tip-buffer ({}) must be smaller than --blocks-to-keep ({})",
            args.tip_buffer,
            args.blocks_to_keep
        );
    }
    if let Some(g) = &args.witness_generator_endpoint &&
        args.witness_endpoint.contains(g)
    {
        eyre::bail!(
            "--witness-generator-endpoint ({g}) must not also appear in --witness-endpoint"
        );
    }
    let config =
        validate_r2_args!(args, ("--r2-connect-timeout-ms", args.r2_connect_timeout_ms.is_some()))?;
    if config.is_configured() && args.data_dir.is_none() {
        eyre::bail!("the R2 witness route requires --data-dir");
    }
    if !args.admission_disabled {
        admission::check_capacity_covers_batch(
            ("--admission-max-concurrent", args.admission_max_concurrent),
            ("--admission-max-queue", args.admission_max_queue),
            ("--batch-item-concurrency", u64::from(args.batch_item_concurrency)),
        )
        .map_err(|e| eyre::eyre!(e))?;
    }
    let req_batch = args.max_response_size.saturating_add(RESPONSE_ENVELOPE_HEADROOM);
    if args.max_batch_response_size < req_batch {
        eyre::bail!(
            "--max-batch-response-size ({}) must be at least --max-response-size ({}) plus {RESPONSE_ENVELOPE_HEADROOM} bytes of headroom",
            args.max_batch_response_size,
            args.max_response_size
        );
    }
    let ceiling = u64::from(u32::MAX);
    if req_batch > ceiling {
        eyre::bail!(
            "--max-response-size ({}) plus {RESPONSE_ENVELOPE_HEADROOM} bytes of envelope headroom must fit the JSON-RPC framework's u32 response ceiling ({ceiling})",
            args.max_response_size
        );
    }
    admin_bind_addr(args)?;
    Ok(config)
}
pub(crate) fn admin_bind_addr(args: &Args) -> Result<Option<SocketAddr>> {
    let Some(raw) = args.admin_addr.as_deref() else { return Ok(None) };
    let raw = raw.trim();
    if raw.is_empty() {
        eyre::bail!("--admin-addr was set to an empty value");
    }
    let addr: SocketAddr =
        raw.parse().map_err(|e| eyre::eyre!("--admin-addr ({raw}) invalid: {e}"))?;
    if !addr.ip().is_loopback() {
        eyre::bail!("--admin-addr ({addr}) must bind loopback");
    }
    Ok(Some(addr))
}

#[cfg(test)]
mod tests {
    use clap::CommandFactory;
    use stateless_test_utils::env::{env_lock, with_env_var, with_env_vars};

    use super::*;
    const BASE: &[&str] =
        &["debug-trace-server", "--rpc-endpoint", "http://r", "--witness-endpoint", "http://w"];
    fn parse_str(s: &str) -> Result<Args, clap::Error> {
        Args::try_parse_from(BASE.iter().copied().chain(s.split_whitespace()))
    }
    fn parse(s: &str) -> Args {
        parse_str(s).unwrap()
    }
    #[test]
    fn endpoint_routing_cache_and_admission_flags() {
        let guard = env_lock();
        let a = Args::try_parse_from(
            "debug-trace-server --rpc-endpoint http://a,http://b --rpc-endpoint http://c --witness-endpoint http://w1,http://w2"
                .split_whitespace(),
        ).unwrap();
        assert_eq!(a.rpc_endpoint, ["http://a", "http://b", "http://c"]);
        let env_w = with_env_var(
            &guard,
            "DEBUG_TRACE_SERVER_WITNESS_ENDPOINT",
            "http://a,http://b",
            || {
                Args::try_parse_from(["debug-trace-server", "--rpc-endpoint", "http://r"])
                    .unwrap()
                    .witness_endpoint
            },
        );
        assert_eq!(env_w, ["http://a", "http://b"]);
        let g = parse("--witness-generator-endpoint http://gen");
        assert_eq!(witness_endpoint_chain(&g), vec!["http://gen", "http://w"]);
        assert!(validate_args(&g).is_ok());
        assert!(validate_args(&parse("--witness-generator-endpoint http://w")).is_err());
        assert_eq!(
            old_block_witness_timeout_secs(&parse("")),
            data_provider::DEFAULT_WITNESS_TIMEOUT_SECS
        );
        assert_eq!(old_block_witness_timeout_secs(&parse("--witness-timeout 20")), 20);
        assert_eq!(
            old_block_witness_timeout_secs(&parse(
                "--witness-timeout 20 --witness-old-block-timeout 3"
            )),
            3
        );
        assert!(validate_args(&parse("--data-dir /tmp/x --tip-buffer 1000")).is_err());
        assert!(validate_args(&parse("--tip-buffer 2000")).is_ok());
        assert_eq!(
            parse("--block-data-cache-max-size 512MB").block_data_cache_max_size,
            512 * 1024 * 1024
        );
        assert_eq!(parse("--admission-max-queue 0").admission_max_queue, 0);
        for bad in [
            "--response-cache-estimated-items 0",
            "--batch-item-concurrency 0",
            "--canonical-hash-memo-capacity 0",
            "--admission-max-concurrent 0",
            "--admission-heavy-max-concurrent 0",
        ] {
            assert!(parse_str(bad).is_err(), "{bad}");
        }
        for bad in [
            "--batch-item-concurrency 16 --admission-max-concurrent 4 --admission-max-queue 4",
            "--max-response-size 512MB --max-batch-response-size 512MB",
            "--max-response-size 5GB --max-batch-response-size 11GB",
        ] {
            assert!(validate_args(&parse(bad)).is_err(), "{bad}");
        }
        for ok in [
            "--batch-item-concurrency 16 --admission-max-concurrent 4 --admission-max-queue 4 --admission-disabled",
            "--max-response-size 2GB --max-batch-response-size 3GB",
        ] {
            assert!(validate_args(&parse(ok)).is_ok(), "{ok}");
        }
        for ok in ["127.0.0.1:8546", "[::1]:8546"] {
            assert!(admin_bind_addr(&parse(&format!("--admin-addr {ok}"))).is_ok());
        }
        for bad in ["0.0.0.0:8546", "localhost:8546", "  "] {
            assert!(
                admin_bind_addr(
                    &Args::try_parse_from(BASE.iter().chain(&["--admin-addr", bad])).unwrap()
                )
                .is_err()
            );
        }
    }
    #[test]
    fn r2_validation_and_redacted_help() {
        let guard = env_lock();
        let s3 = "--r2-endpoint https://acc.r2.cloudflarestorage.com --r2-bucket witness-mainnet --r2-access-key-id ak --r2-secret-access-key sk";
        assert!(validate_args(&parse(&format!("{s3} --data-dir /tmp/dts-test"))).is_ok());
        for bad in [
            s3.to_string(),
            "--r2-connect-timeout-ms 2000".into(),
            "--r2-custom-domain https://w.example.com".into(),
            "--r2-custom-domain https://w.example.com --r2-connections 0 --data-dir /tmp/dts"
                .into(),
            format!("{s3} --r2-custom-domain https://w.example.com --data-dir /tmp/dts"),
        ] {
            assert!(validate_args(&parse(&bad)).is_err(), "{bad}");
        }
        assert!(
            validate_args(&parse("--r2-custom-domain https://w.example.com --data-dir /tmp/dts"))
                .is_ok()
        );
        let vars = [
            ("DEBUG_TRACE_SERVER_R2_ACCESS_CLIENT_ID", "leaked-client-id"),
            ("DEBUG_TRACE_SERVER_R2_ACCESS_CLIENT_SECRET", "leaked-client-secret"),
            ("DEBUG_TRACE_SERVER_R2_SECRET_ACCESS_KEY", "leaked-secret-access-key"),
        ];
        let help = with_env_vars(&guard, &vars, || Args::command().render_long_help().to_string());
        for (name, val) in vars {
            assert!(help.contains(name) && !help.contains(val));
        }
    }
}
