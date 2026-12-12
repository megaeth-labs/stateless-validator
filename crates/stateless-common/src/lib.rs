pub mod atomic_write;
pub mod block_list;
pub mod logging;
pub mod metrics;
pub use metrics::{RpcMethod, RpcMetrics};
pub mod rpc_client;
pub use rpc_client::{
    BlockRef, CodeFetchError, RpcClient, RpcClientConfig, RpcDeadlineExceeded,
    SetValidatedChainResponse, WitnessFetchError, WitnessRequestKeys, parse_block_header_only,
    parse_block_json, parse_block_json_serial,
};
pub use stateless_r2::fetch::{
    DEFAULT_CONNECT_TIMEOUT, FetchTimeouts, RetryPacing as BackoffPolicy,
};
pub mod witness_encoding;
pub use witness_encoding::{
    WITNESS_RESPONSE_VERSION_PREFIX, WITNESS_ZSTD_LEVEL, WitnessDecodingError,
    WitnessEncodingError, decode_witness_payload, decode_witness_payload_executor,
    decode_witness_payload_light, decode_witness_response, decode_witness_response_executor,
    decode_witness_response_light, encode_witness_payload, encode_witness_response,
};
pub mod r2_args;
pub use r2_args::{R2Config, R2CountFlag, R2Flag, R2Flags, R2TuningFlag, validate_r2_flags};
pub mod r2_witness;
pub use r2_witness::{
    R2_FRONTIER_WINDOW, R2Band, R2Metrics, R2WitnessError, R2WitnessTransport,
    decode_on_blocking_pool, r2_band,
};
pub mod secret;
pub use secret::RedactedSecret;
pub mod witness_size;
pub use witness_size::WitnessSizeBreakdown;
/// Default port for Prometheus metrics HTTP endpoint.
pub const DEFAULT_METRICS_PORT: u16 = 9090;

#[cfg(test)]
mod test_support;
