//! Direct-from-R2 witness source for the validator (full payload decode + metrics + stage budget).
use std::time::{Duration, Instant};

use alloy_primitives::B256;
use salt::SaltWitness;
pub use stateless_common::R2WitnessError;
use stateless_common::{R2WitnessTransport, WitnessSizeBreakdown, decode_witness_payload, r2_band};
use stateless_core::withdrawals::MptWitness;
use tracing::{debug, trace, warn};

use crate::metrics::R2WitnessMetrics as M;
const MAX_ATTEMPTS: usize = 3;
#[derive(Debug)]
pub struct R2WitnessClient {
    transport: R2WitnessTransport,
    stage_timeout: Duration,
}
impl R2WitnessClient {
    pub const fn new(transport: R2WitnessTransport, stage_timeout: Duration) -> Self {
        Self { transport, stage_timeout }
    }
    pub async fn get_witness(
        &self,
        n: u64,
        h: B256,
        head: u64,
    ) -> Result<(SaltWitness, MptWitness), R2WitnessError> {
        let t0 = Instant::now();
        match self
            .transport
            .fetch_and_decode(
                n,
                h,
                MAX_ATTEMPTS,
                Some(t0 + self.stage_timeout),
                None,
                M::on_retry,
                decode_witness_payload,
            )
            .await
        {
            Ok((w, qw)) => {
                trace!(number = n, "R2 witness fetched and decoded");
                M::on_fetch_success(
                    t0.elapsed().saturating_sub(qw).as_secs_f64(),
                    WitnessSizeBreakdown::new(&w.0, &w.1),
                );
                Ok(w)
            }
            Err(e) => {
                if e.is_frontier_miss(r2_band(head, n)) {
                    M::on_frontier_miss();
                    debug!(number = n, hash = %h, "Frontier witness not in R2 yet; fetching over RPC");
                } else {
                    M::on_error(e.kind());
                    warn!(number = n, hash = %h, kind = e.kind(), error = %e, "R2 witness fetch failed, falling back to RPC");
                }
                Err(e)
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use std::{str::FromStr, sync::atomic::Ordering, time::Duration};

    use stateless_common::BackoffPolicy;
    use stateless_r2::{
        fetch::{FetchTimeouts, R2GetError},
        keys,
    };
    use stateless_test_utils::{
        fixtures::TestFixtures,
        mock_r2::{mock_r2, mock_r2_held},
    };

    use super::*;
    fn mk(ep: &str, to: Duration) -> R2WitnessClient {
        let tr = R2WitnessTransport::new(
            ep,
            "witness-test".into(),
            "ak".into(),
            "sk".into(),
            FetchTimeouts {
                per_attempt: Duration::from_secs(5),
                connect: stateless_r2::fetch::DEFAULT_CONNECT_TIMEOUT,
            },
            BackoffPolicy::new(Duration::from_millis(5), Duration::from_millis(20)),
            None,
        )
        .unwrap();
        R2WitnessClient::new(tr, to)
    }
    #[tokio::test]
    async fn full_decode_key_format_and_stage_timeout() {
        let h =
            B256::from_str("0x05dd41e545b25db0ce04f628e6e1705232240c70a0435c8233ac4479176fe6b0")
                .unwrap();
        assert_eq!(
            keys::block_object_key(6_632_136, h),
            "block/6632000_6632999/6632136.0x05dd41e545b25db0ce04f628e6e1705232240c70a0435c8233ac4479176fe6b0"
        );
        let (sw, mw): (_, MptWitness) = TestFixtures::mainnet_shared().first_paired_witness();
        let (_, payload) = stateless_common::encode_witness_payload(&sw, &mw).unwrap();
        let (ep, hits) = mock_r2(vec![(200, payload)]).await;
        let (ds, dm) = mk(&ep, Duration::from_secs(5)).get_witness(1, B256::ZERO, 0).await.unwrap();
        assert_eq!((ds, dm, hits.load(Ordering::SeqCst)), (sw, mw, 1));
        let (ep, hits) = mock_r2(vec![(503, "overloaded")]).await;
        assert!(matches!(
            mk(&ep, Duration::from_secs(5)).get_witness(1, B256::ZERO, 0).await.unwrap_err(),
            R2WitnessError::Get(R2GetError::Throttled { .. })
        ));
        assert_eq!(hits.load(Ordering::SeqCst), MAX_ATTEMPTS);
        let stage = Duration::from_millis(200);
        let (ep, _) = mock_r2_held(200, Duration::from_secs(30)).await;
        let t0 = Instant::now();
        assert!(mk(&ep, stage).get_witness(1, B256::ZERO, 0).await.is_err());
        assert!(t0.elapsed() >= stage && t0.elapsed() < Duration::from_secs(2));
    }
}
