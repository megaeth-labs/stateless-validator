//! Witness fetcher for `backfill`: R2 S3 bucket first when `--r2-*` flags are set, RPC fallback.
use std::{
    sync::{
        Arc,
        atomic::{AtomicU64, Ordering},
    },
    time::{Duration, Instant},
};

use alloy_primitives::B256;
use clap::Args;
use eyre::Result;
use stateless_common::{
    BackoffPolicy, DEFAULT_CONNECT_TIMEOUT, FetchTimeouts, R2CountFlag, R2Flag, R2Flags,
    R2TuningFlag, R2WitnessTransport, RedactedSecret, RpcClient, decode_witness_payload_light,
    r2_band, validate_r2_flags,
};
use stateless_core::{LightWitness, withdrawals::MptWitness};
use tracing::{debug, info, warn};
const MAX_ATTEMPTS: usize = 3;
const DEFAULT_R2_TIMEOUT_MS: u64 = 5_000;
const WARN_FIRST: u64 = 10;
const WARN_EVERY: u64 = 1_000;
#[derive(Args, Debug, Clone, Default)]
pub struct R2Args {
    #[clap(long, env = "COVERAGE_REPLAYER_R2_ENDPOINT")]
    pub r2_endpoint: Option<String>,
    #[clap(long, env = "COVERAGE_REPLAYER_R2_BUCKET")]
    pub r2_bucket: Option<String>,
    #[clap(long, env = "COVERAGE_REPLAYER_R2_ACCESS_KEY_ID")]
    pub r2_access_key_id: Option<String>,
    #[clap(long, env = "COVERAGE_REPLAYER_R2_SECRET_ACCESS_KEY", hide_env_values = true)]
    pub r2_secret_access_key: Option<RedactedSecret>,
    #[clap(long, env = "COVERAGE_REPLAYER_R2_TIMEOUT_MS", value_parser = clap::value_parser!(u64).range(100..))]
    pub r2_timeout_ms: Option<u64>,
}
impl R2Args {
    pub fn source(&self, retry: BackoffPolicy) -> Result<Option<R2Source>> {
        let tuning = [R2TuningFlag::new("--r2-timeout-ms", self.r2_timeout_ms.is_some())];
        let u = |n| R2Flag::new(n, None);
        let flags = R2Flags {
            endpoint: R2Flag::new("--r2-endpoint", self.r2_endpoint.as_deref()),
            bucket: R2Flag::new("--r2-bucket", self.r2_bucket.as_deref()),
            access_key_id: R2Flag::new("--r2-access-key-id", self.r2_access_key_id.as_deref()),
            secret_access_key: R2Flag::new(
                "--r2-secret-access-key",
                self.r2_secret_access_key.as_ref().map(AsRef::as_ref),
            ),
            custom_domain: u("--r2-custom-domain"),
            access_client_id: u("--r2-access-client-id"),
            access_client_secret: u("--r2-access-client-secret"),
            connections: u("--r2-connections"),
            max_concurrent_requests: R2CountFlag::new("--r2-max-concurrent-requests", None),
            tuning: &tuning,
        };
        let budget = Duration::from_millis(self.r2_timeout_ms.unwrap_or(DEFAULT_R2_TIMEOUT_MS));
        let timeouts = FetchTimeouts { per_attempt: budget, connect: DEFAULT_CONNECT_TIMEOUT };
        let Some(transport) = R2WitnessTransport::from_config(
            validate_r2_flags(&flags)?,
            timeouts,
            retry,
            Arc::new(()),
        )?
        else {
            info!("witness source: the --witness-endpoint chain (no --r2-* target configured)");
            return Ok(None);
        };
        info!(origin = %transport.origin(), bucket = %self.r2_bucket.as_deref().unwrap_or("-"), timeout = ?budget, "witness source: R2 first, --witness-endpoint fallback");
        Ok(Some(R2Source { transport, budget }))
    }
}
pub struct R2Source {
    transport: R2WitnessTransport,
    budget: Duration,
}
pub struct WitnessSource {
    rpc: Arc<RpcClient>,
    r2: Option<R2Source>,
    tip: u64,
    from_r2: AtomicU64,
    from_rpc: AtomicU64,
    r2_failures: AtomicU64,
}
impl WitnessSource {
    pub fn new(rpc: Arc<RpcClient>, r2: Option<R2Source>, tip: u64) -> Self {
        Self {
            rpc,
            r2,
            tip,
            from_r2: AtomicU64::new(0),
            from_rpc: AtomicU64::new(0),
            r2_failures: AtomicU64::new(0),
        }
    }
    pub async fn get(&self, number: u64, hash: B256) -> (LightWitness, MptWitness) {
        if let Some(r2) = &self.r2 {
            let dl = Some(Instant::now() + r2.budget);
            match r2
                .transport
                .fetch_and_decode(
                    number,
                    hash,
                    MAX_ATTEMPTS,
                    dl,
                    None,
                    || {},
                    decode_witness_payload_light,
                )
                .await
            {
                Ok((w, _)) => {
                    self.from_r2.fetch_add(1, Ordering::Relaxed);
                    return w;
                }
                Err(e) if e.is_frontier_miss(r2_band(self.tip, number)) => {
                    debug!(number, %hash, "witness not in R2 yet; fetching over RPC");
                }
                Err(e) => {
                    let f = self.r2_failures.fetch_add(1, Ordering::Relaxed) + 1;
                    if f <= WARN_FIRST || f.is_multiple_of(WARN_EVERY) {
                        warn!(number, %hash, kind = e.kind(), error = %e, failures = f, "R2 fetch failed; falling back to RPC");
                    } else {
                        debug!(number, %hash, kind = e.kind(), error = %e, "R2 fetch failed; falling back to RPC");
                    }
                }
            }
        }
        self.from_rpc.fetch_add(1, Ordering::Relaxed);
        self.rpc.get_witness_light(number, hash).await
    }
    pub fn log_summary(&self) {
        info!(
            r2 = self.from_r2.load(Ordering::Relaxed),
            rpc = self.from_rpc.load(Ordering::Relaxed),
            r2_failures = self.r2_failures.load(Ordering::Relaxed),
            "witnesses fetched"
        );
    }
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::AtomicUsize;

    use clap::CommandFactory;
    use stateless_common::{encode_witness_payload, encode_witness_response};
    use stateless_test_utils::{
        fixtures::TestFixtures,
        mock_r2::{mock_r2, mock_r2_held},
        mock_rpc::serve,
    };

    use super::*;
    #[derive(clap::Parser)]
    struct TestCli {
        #[clap(flatten)]
        r2: R2Args,
    }
    fn retry() -> BackoffPolicy {
        BackoffPolicy::new(Duration::from_millis(5), Duration::from_millis(20))
    }
    fn quad(ep: &str) -> R2Args {
        R2Args {
            r2_endpoint: Some(ep.into()),
            r2_bucket: Some("witness-test".into()),
            r2_access_key_id: Some("ak".into()),
            r2_secret_access_key: Some("sk".into()),
            ..R2Args::default()
        }
    }
    #[tokio::test]
    async fn r2_flags_hit_fallback_and_timeout_budget() {
        assert!(R2Args::default().source(retry()).unwrap().is_none());
        let bad1 = R2Args {
            r2_endpoint: Some("https://a.r2.cloudflarestorage.com".into()),
            ..Default::default()
        };
        let bad2 = R2Args { r2_timeout_ms: Some(1_000), ..Default::default() };
        assert!(bad1.source(retry()).is_err() && bad2.source(retry()).is_err());
        assert!(!format!("{:?}", quad("https://a.r2.cloudflarestorage.com")).contains("\"sk\""));
        let cmd = TestCli::command();
        for (id, var) in [
            ("r2_endpoint", "COVERAGE_REPLAYER_R2_ENDPOINT"),
            ("r2_bucket", "COVERAGE_REPLAYER_R2_BUCKET"),
            ("r2_access_key_id", "COVERAGE_REPLAYER_R2_ACCESS_KEY_ID"),
            ("r2_secret_access_key", "COVERAGE_REPLAYER_R2_SECRET_ACCESS_KEY"),
            ("r2_timeout_ms", "COVERAGE_REPLAYER_R2_TIMEOUT_MS"),
        ] {
            let a = cmd.get_arguments().find(|a| a.get_id() == id).expect(id);
            assert_eq!(a.get_env().and_then(|v| v.to_str()), Some(var));
        }
        let (salt, mpt): (_, MptWitness) = TestFixtures::mainnet_shared().first_paired_witness();
        let (_, payload) = encode_witness_payload(&salt, &mpt).unwrap();
        let (wire, exp) = (
            encode_witness_response(&salt, &mpt).unwrap(),
            decode_witness_payload_light(&payload).unwrap(),
        );
        let hits = Arc::new(AtomicUsize::new(0));
        let (_srv, url) = serve((hits.clone(), wire), |m| {
            m.register_method("mega_getBlockWitness", |_, (h, w), _| {
                h.fetch_add(1, Ordering::SeqCst);
                w.clone()
            })
            .unwrap();
        })
        .await;
        let rpc = Arc::new(RpcClient::new(&["http://rpc.invalid"], &[&url]).unwrap());
        let (ep, r2_hits) = mock_r2(vec![(200, payload)]).await;
        let ws = WitnessSource::new(rpc.clone(), quad(&ep).source(retry()).unwrap(), 0);
        assert_eq!(ws.get(1, B256::ZERO).await, exp);
        assert_eq!((r2_hits.load(Ordering::SeqCst), hits.load(Ordering::SeqCst)), (1, 0));
        for (st, body, tip, fail) in
            [(404, "missing", 10_000, 1), (200, "bad", 10_000, 1), (404, "", 0, 0)]
        {
            let (ep, _) = mock_r2(vec![(st, body)]).await;
            let ws = WitnessSource::new(rpc.clone(), quad(&ep).source(retry()).unwrap(), tip);
            assert_eq!(
                (ws.get(1, B256::ZERO).await, ws.r2_failures.load(Ordering::Relaxed)),
                (exp.clone(), fail)
            );
        }
        let (ep, _) = mock_r2_held(200, Duration::from_secs(30)).await;
        let ws = WitnessSource::new(
            rpc,
            R2Args { r2_timeout_ms: Some(150), ..quad(&ep) }.source(retry()).unwrap(),
            10_000,
        );
        let t0 = Instant::now();
        assert_eq!(ws.get(1, B256::ZERO).await, exp);
        let dt = t0.elapsed();
        assert!(dt >= Duration::from_millis(140) && dt < Duration::from_secs(2));
    }
}
