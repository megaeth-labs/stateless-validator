//! Shared RPC metrics traits, outcome labels, histogram buckets, and Prometheus installer.
use crate::witness_size::WitnessSizeBreakdown;
#[cfg(feature = "prometheus-exporter")]
pub fn install_prometheus_exporter(
    addr: std::net::SocketAddr,
    bucket_specs: &[(&str, &[f64])],
) -> eyre::Result<()> {
    use metrics_exporter_prometheus::{Matcher, PrometheusBuilder};
    bucket_specs
        .iter()
        .fold(PrometheusBuilder::new(), |b, &(name, buckets)| {
            b.set_buckets_for_metric(Matcher::Full(name.to_owned()), buckets)
                .expect("valid bucket config")
        })
        .with_http_listener(addr)
        .install()
        .map_err(|e| eyre::eyre!("Failed to install Prometheus exporter: {e}"))
}
pub const BYTE_BUCKETS: &[f64] =
    &[1_024.0, 10_240.0, 51_200.0, 204_800.0, 1_048_576.0, 5_242_880.0, 20_971_520.0];
pub const REORG_DEPTH_BUCKETS: &[f64] = &[1.0, 2.0, 3.0, 5.0, 10.0, 20.0, 50.0];
macro_rules! str_enum {
    ($(#[$m:meta])* $vis:vis enum $name:ident { $($v:ident => $s:literal),* $(,)? }) => {
        $(#[$m])*
        $vis enum $name { $($v),* }
        impl $name {
            pub fn as_str(&self) -> &'static str { match self { $(Self::$v => $s),* } }
        }
    };
}
str_enum! {
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub enum RpcMethod {
        EthGetCodeByHash => "eth_getCodeByHash",
        EthGetBlock => "eth_getBlockByNumber",
        EthBlockNumber => "eth_blockNumber",
        EthGetHeader => "eth_getHeader",
        EthGetTransactionByHash => "eth_getTransactionByHash",
        MegaGetBlockWitness => "mega_getBlockWitness",
        MegaSetValidatedChain => "mega_setValidatedChain",
    }
}
str_enum! {
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    #[non_exhaustive]
    pub enum RpcAttemptOutcome {
        Success => "success",
        Error => "error",
        Timeout => "timeout",
        DeadlineClamped => "deadline_clamped",
    }
}
impl RpcAttemptOutcome {
    pub fn is_success(&self) -> bool {
        matches!(self, Self::Success)
    }
}
pub trait RpcMetrics: Send + Sync {
    fn on_rpc_attempt(
        &self,
        method: RpcMethod,
        provider: &str,
        outcome: RpcAttemptOutcome,
        duration_secs: f64,
    );
    fn on_rpc_retry(&self, _method: RpcMethod) {}
    fn on_rpc_permit_wait(&self, _method: RpcMethod, _wait_secs: f64) {}
    fn on_rpc_deadline_exceeded(&self, _method: RpcMethod, _elapsed_secs: f64) {}
    fn on_witness_fetch(&self, breakdown: WitnessSizeBreakdown);
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn method_and_outcome_labels() {
        assert_eq!(RpcMethod::EthGetBlock.as_str(), "eth_getBlockByNumber");
        assert_eq!(RpcMethod::MegaGetBlockWitness.as_str(), "mega_getBlockWitness");
        assert_eq!(RpcMethod::MegaSetValidatedChain.as_str(), "mega_setValidatedChain");
        assert!(RpcAttemptOutcome::Success.is_success());
        assert!(!RpcAttemptOutcome::Error.is_success() && !RpcAttemptOutcome::Timeout.is_success());
        assert_eq!(RpcAttemptOutcome::DeadlineClamped.as_str(), "deadline_clamped");
    }
}
