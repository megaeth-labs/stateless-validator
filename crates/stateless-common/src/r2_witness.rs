//! Shared direct-from-R2 witness transport, frontier banding, and error taxonomy.
use std::{
    sync::Arc,
    time::{Duration, Instant},
};

use alloy_primitives::B256;
use stateless_r2::{
    fetch::{CfAccessCredentials, FetchTimeouts, R2GetError, R2ObjectFetcher},
    keys,
};
use tokio::task::JoinError;

use crate::{BackoffPolicy, R2Config, WitnessDecodingError};
pub const R2_FRONTIER_WINDOW: u64 = 32;
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum R2Band {
    Frontier,
    Historical,
}
pub fn r2_band(tip: u64, block_number: u64) -> R2Band {
    match block_number.checked_add(R2_FRONTIER_WINDOW) {
        Some(h) if h <= tip => R2Band::Historical,
        _ => R2Band::Frontier,
    }
}
#[derive(Debug, thiserror::Error)]
pub enum R2WitnessError {
    #[error(transparent)]
    Get(#[from] R2GetError),
    #[error("R2 witness for block {number} (key {key}) failed to decode: {source}")]
    Decode { number: u64, key: String, source: WitnessDecodingError },
    #[error("R2 witness decode for block {number} (key {key}) outran the deadline")]
    DecodeTimeout { number: u64, key: String },
    #[error("R2 witness decode task for block {number} (key {key}) panicked: {source}")]
    DecodePanicked { number: u64, key: String, source: JoinError },
}
impl R2WitnessError {
    pub const KINDS: &'static [&'static str] = &[
        "missing",
        "transport",
        "throttled",
        "status",
        "connect",
        "deadline",
        "decode",
        "decode_timeout",
        "decode_panicked",
    ];
    pub const fn kind(&self) -> &'static str {
        match self {
            Self::Get(e) => e.kind(),
            Self::Decode { .. } => "decode",
            Self::DecodeTimeout { .. } => "decode_timeout",
            Self::DecodePanicked { .. } => "decode_panicked",
        }
    }
    pub const fn is_missing(&self) -> bool {
        matches!(self, Self::Get(R2GetError::Missing { .. }))
    }
    pub const fn is_frontier_miss(&self, band: R2Band) -> bool {
        self.is_missing() && matches!(band, R2Band::Frontier)
    }
}
pub async fn decode_on_blocking_pool<T: Send + 'static>(
    bytes: impl AsRef<[u8]> + Send + 'static,
    number: u64,
    hash: B256,
    deadline: Option<Instant>,
    decode: impl FnOnce(&[u8]) -> Result<T, WitnessDecodingError> + Send + 'static,
) -> Result<T, R2WitnessError> {
    let key = || keys::block_object_key(number, hash);
    if deadline.is_some_and(|d| Instant::now() >= d) {
        return Err(R2WitnessError::DecodeTimeout { number, key: key() });
    }
    let task = tokio::task::spawn_blocking(move || decode(bytes.as_ref()));
    let joined = match deadline {
        Some(d) => tokio::time::timeout_at(d.into(), task)
            .await
            .map_err(|_| R2WitnessError::DecodeTimeout { number, key: key() })?,
        None => task.await,
    };
    match joined {
        Ok(Ok(v)) => Ok(v),
        Ok(Err(source)) => Err(R2WitnessError::Decode { number, key: key(), source }),
        Err(source) => Err(R2WitnessError::DecodePanicked { number, key: key(), source }),
    }
}
pub trait R2Metrics: Send + Sync {
    fn on_target(&self, target: &'static str);
    fn on_connections(&self, connections: usize);
    fn on_negotiated_version(&self, version: &'static str);
}
impl R2Metrics for () {
    fn on_target(&self, _: &'static str) {}
    fn on_connections(&self, _: usize) {}
    fn on_negotiated_version(&self, _: &'static str) {}
}
#[derive(Debug)]
pub struct R2WitnessTransport {
    fetcher: R2ObjectFetcher,
    max_concurrent_requests: Option<usize>,
}
impl R2WitnessTransport {
    pub fn new(
        ep: &str,
        bucket: String,
        ak: String,
        sk: String,
        to: FetchTimeouts,
        bo: BackoffPolicy,
        max_c: Option<usize>,
    ) -> eyre::Result<Self> {
        let fetcher =
            R2ObjectFetcher::new(ep, bucket, ak, sk, to, bo, max_c).map_err(|e| eyre::eyre!(e))?;
        Ok(Self { fetcher, max_concurrent_requests: max_c })
    }
    pub fn new_custom_domain(
        dom: &str,
        access: Option<CfAccessCredentials>,
        to: FetchTimeouts,
        bo: BackoffPolicy,
        max_c: Option<usize>,
        conns: usize,
        on_ver: impl Fn(&'static str) + Send + Sync + 'static,
    ) -> eyre::Result<Self> {
        let fetcher = R2ObjectFetcher::new_custom_domain(dom, access, to, bo, max_c, conns)
            .map(|f| f.on_version_observed(on_ver))
            .map_err(|e| eyre::eyre!(e))?;
        Ok(Self { fetcher, max_concurrent_requests: max_c })
    }
    pub fn from_config(
        config: R2Config,
        to: FetchTimeouts,
        bo: BackoffPolicy,
        metrics: Arc<dyn R2Metrics>,
    ) -> eyre::Result<Option<Self>> {
        let tr = match config {
            R2Config::None => return Ok(None),
            R2Config::CustomDomain { domain, access, connections, max_concurrent_requests: mc } => {
                let obs = Arc::clone(&metrics);
                let t =
                    Self::new_custom_domain(&domain, access, to, bo, mc, connections, move |v| {
                        obs.on_negotiated_version(v)
                    })?;
                metrics.on_connections(t.connections());
                t
            }
            R2Config::S3 {
                endpoint,
                bucket,
                access_key_id: ak,
                secret_access_key: sk,
                max_concurrent_requests: mc,
            } => Self::new(&endpoint, bucket, ak, sk.as_ref().to_owned(), to, bo, mc)?,
        };
        metrics.on_target(tr.target_label());
        Ok(Some(tr))
    }
    #[allow(clippy::too_many_arguments)]
    pub async fn fetch_and_decode<T: Send + 'static>(
        &self,
        number: u64,
        hash: B256,
        max_attempts: usize,
        get_dl: Option<Instant>,
        dec_dl: Option<Instant>,
        on_retry: impl Fn(),
        decode: impl FnOnce(&[u8]) -> Result<T, WitnessDecodingError> + Send + 'static,
    ) -> Result<(T, Duration), R2WitnessError> {
        let f = self.fetcher.get_block_object(number, hash, max_attempts, get_dl, on_retry).await?;
        Ok((decode_on_blocking_pool(f.bytes, number, hash, dec_dl, decode).await?, f.queue_wait))
    }
    pub fn fetcher(&self) -> &R2ObjectFetcher {
        &self.fetcher
    }
    pub fn origin(&self) -> &str {
        self.fetcher.origin()
    }
    pub const fn target_label(&self) -> &'static str {
        self.fetcher.target_label()
    }
    pub fn connections(&self) -> usize {
        self.fetcher.connections()
    }
    pub fn max_concurrent_requests(&self) -> Option<usize> {
        self.max_concurrent_requests
    }
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::Ordering;

    use stateless_core::withdrawals::MptWitness;
    use stateless_test_utils::{
        fixtures::TestFixtures,
        mock_r2::{mock_r2, mock_r2_capturing},
    };

    use super::*;
    use crate::{decode_witness_payload_light, encode_witness_payload};
    #[tokio::test]
    async fn band_kinds_fetch_decode_and_errors() {
        assert_eq!(
            (
                r2_band(0, 100),
                r2_band(5000, 5000 - R2_FRONTIER_WINDOW + 1),
                r2_band(5000, 5000 - R2_FRONTIER_WINDOW),
                r2_band(u64::MAX, u64::MAX),
            ),
            (R2Band::Frontier, R2Band::Frontier, R2Band::Historical, R2Band::Frontier)
        );
        assert!(R2GetError::KINDS.iter().all(|k| R2WitnessError::KINDS.contains(k)));
        let m = R2WitnessError::Get(R2GetError::Missing { number: 1, key: "k".into() });
        assert!(m.is_frontier_miss(R2Band::Frontier) && !m.is_frontier_miss(R2Band::Historical));
        let (to, bo) = (
            FetchTimeouts {
                per_attempt: Duration::from_secs(5),
                connect: stateless_r2::fetch::DEFAULT_CONNECT_TIMEOUT,
            },
            BackoffPolicy::new(Duration::from_millis(5), Duration::from_millis(20)),
        );
        let mk_s3 = |ep: &str| {
            R2WitnessTransport::new(
                ep,
                "witness-test".into(),
                "ak".into(),
                "sk".into(),
                to,
                bo,
                None,
            )
        };
        assert!(
            mk_s3("https://a.com/p").is_err() &&
                R2WitnessTransport::new_custom_domain(
                    "https://w.com/p",
                    None,
                    to,
                    bo,
                    None,
                    1,
                    |_| {}
                )
                .is_err()
        );
        let (sw, mw): (_, MptWitness) = TestFixtures::mainnet_shared().first_paired_witness();
        let (_, payload) = encode_witness_payload(&sw, &mw).unwrap();
        let (exp_light, _) = decode_witness_payload_light(&payload).unwrap();
        let dl = || Some(Instant::now() + Duration::from_secs(5));
        let (dom, _, heads) = mock_r2_capturing(vec![(200, payload.clone())]).await;
        let tr =
            R2WitnessTransport::new_custom_domain(&dom, None, to, bo, None, 1, |_| {}).unwrap();
        let ((light, dec_mpt), _) = tr
            .fetch_and_decode(1, B256::ZERO, 3, dl(), dl(), || {}, decode_witness_payload_light)
            .await
            .unwrap();
        assert_eq!((light.kvs, dec_mpt), (exp_light.kvs, mw));
        let head = heads.lock().unwrap()[0].to_lowercase();
        assert!(head.starts_with("get /block/0_999/1.") && !head.contains("authorization:"));
        for (resp, exp_hits, kind) in [
            ((404, "<Code>NoSuchKey</Code>"), 1, "missing"),
            ((503, "overloaded"), 3, "throttled"),
            ((200, "not a zstd witness"), 1, "decode"),
        ] {
            let (ep, hits) = mock_r2(vec![resp]).await;
            let err = mk_s3(&ep)
                .unwrap()
                .fetch_and_decode(1, B256::ZERO, 3, dl(), dl(), || {}, decode_witness_payload_light)
                .await
                .unwrap_err();
            assert_eq!((err.kind(), hits.load(Ordering::SeqCst)), (kind, exp_hits));
        }
        assert_eq!(
            decode_on_blocking_pool(
                payload,
                1,
                B256::ZERO,
                Some(Instant::now()),
                decode_witness_payload_light
            )
            .await
            .unwrap_err()
            .kind(),
            "decode_timeout"
        );
        assert_eq!(
            decode_on_blocking_pool(vec![7u8; 4], 1, B256::ZERO, None, |b| Ok(b.len()))
                .await
                .unwrap(),
            4
        );
    }
}
