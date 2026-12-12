//! Loopback-only admin RPC on a dedicated single-threaded runtime for retuning admission limits.
use std::{net::SocketAddr, sync::Arc, thread};

use eyre::{Result, eyre};
use jsonrpsee::{
    core::RpcResult,
    proc_macros::rpc,
    server::{Server, ServerConfig, ServerHandle},
};
use serde::Serialize;
use tracing::{info, warn};

use super::{
    admission::{AdmissionLimiter, check_capacity_covers_batch},
    service::invalid_params_err,
};
#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ConcurrencyLimitInfo {
    pub queued_requests: u64,
    pub executing_requests: u64,
    pub max_queue_size: u64,
    pub max_concurrent: u64,
    pub heavy_executing_requests: u64,
    pub heavy_max_concurrent: u64,
}
#[rpc(server, namespace = "admin")]
pub trait AdminRpc {
    #[method(name = "getConcurrencyLimit")]
    async fn get_concurrency_limit(&self) -> RpcResult<ConcurrencyLimitInfo>;
    #[method(name = "setConcurrencyLimit")]
    async fn set_concurrency_limit(
        &self,
        max_concurrent: Option<u64>,
        max_queue_size: Option<u64>,
        heavy_max_concurrent: Option<u64>,
    ) -> RpcResult<ConcurrencyLimitInfo>;
}
pub struct AdminApi {
    limiter: Arc<AdmissionLimiter>,
    batch_item_concurrency: u64,
}
impl AdminApi {
    fn snapshot(&self) -> ConcurrencyLimitInfo {
        ConcurrencyLimitInfo {
            queued_requests: self.limiter.queued() as u64,
            executing_requests: self.limiter.executing() as u64,
            max_queue_size: self.limiter.max_queue(),
            max_concurrent: self.limiter.max_concurrent(),
            heavy_executing_requests: self.limiter.heavy_executing() as u64,
            heavy_max_concurrent: self.limiter.heavy_max_concurrent(),
        }
    }
}
#[jsonrpsee::core::async_trait]
impl AdminRpcServer for AdminApi {
    async fn get_concurrency_limit(&self) -> RpcResult<ConcurrencyLimitInfo> {
        Ok(self.snapshot())
    }
    async fn set_concurrency_limit(
        &self,
        max_concurrent: Option<u64>,
        max_queue_size: Option<u64>,
        heavy_max_concurrent: Option<u64>,
    ) -> RpcResult<ConcurrencyLimitInfo> {
        if max_concurrent == Some(0) {
            return Err(invalid_params_err("maxConcurrent must be at least 1"));
        }
        if heavy_max_concurrent == Some(0) {
            return Err(invalid_params_err("heavyMaxConcurrent must be at least 1"));
        }
        check_capacity_covers_batch(
            ("maxConcurrent", max_concurrent.unwrap_or_else(|| self.limiter.max_concurrent())),
            ("maxQueueSize", max_queue_size.unwrap_or_else(|| self.limiter.max_queue())),
            ("the batch item concurrency", self.batch_item_concurrency),
        )
        .map_err(invalid_params_err)?;
        let before = self.snapshot();
        if let Some(p) = max_concurrent {
            self.limiter.set_max_concurrent(p);
        }
        if let Some(p) = max_queue_size {
            self.limiter.set_max_queue(p);
        }
        if let Some(p) = heavy_max_concurrent {
            self.limiter.set_heavy_max_concurrent(p);
        }
        let after = self.snapshot();
        info!(
            max_concurrent_before = before.max_concurrent,
            max_concurrent_after = after.max_concurrent,
            max_queue_before = before.max_queue_size,
            max_queue_after = after.max_queue_size,
            heavy_before = before.heavy_max_concurrent,
            heavy_after = after.heavy_max_concurrent,
            "Admission limits changed over admin RPC"
        );
        Ok(after)
    }
}
pub(crate) fn spawn(
    addr: SocketAddr,
    limiter: Arc<AdmissionLimiter>,
    batch_item_concurrency: u64,
) -> Result<SocketAddr> {
    let (tx, rx) = std::sync::mpsc::channel();
    thread::Builder::new()
        .name("dts-admin".to_owned())
        .spawn(move || match bind(addr, limiter, batch_item_concurrency) {
            Ok((runtime, bound, handle)) => {
                if tx.send(Ok(bound)).is_err() {
                    warn!("admin listener caller gone; shutting down");
                    return;
                }
                runtime.block_on(handle.stopped());
            }
            Err(e) => {
                let _ = tx.send(Err(e));
            }
        })
        .map_err(|e| eyre!("failed to spawn admin listener thread: {e}"))?;
    let bound = rx.recv().map_err(|_| eyre!("admin listener exited before binding"))??;
    info!(admin_addr = %bound, "Admin RPC listening");
    Ok(bound)
}
fn bind(
    addr: SocketAddr,
    limiter: Arc<AdmissionLimiter>,
    batch_item_concurrency: u64,
) -> Result<(tokio::runtime::Runtime, SocketAddr, ServerHandle)> {
    let runtime = tokio::runtime::Builder::new_current_thread().enable_all().build()?;
    let (bound, handle) = runtime.block_on(async {
        let config = ServerConfig::builder().max_connections(8).build();
        let server = Server::builder()
            .set_config(config)
            .build(addr)
            .await
            .map_err(|e| eyre!("failed to bind --admin-addr ({addr}): {e}"))?;
        let bound = server.local_addr()?;
        Ok::<_, eyre::Report>((
            bound,
            server.start(AdminApi { limiter, batch_item_concurrency }.into_rpc()),
        ))
    })?;
    Ok((runtime, bound, handle))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        response_cache::TraceWeight,
        rpc::middleware::test_support::{far, post_raw},
    };
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn admin_rpc_validation_and_live_listener() {
        let lim = AdmissionLimiter::new(4, 32, 2);
        let api = AdminApi { limiter: Arc::clone(&lim), batch_item_concurrency: 16 };
        let inv = jsonrpsee::types::error::INVALID_PARAMS_CODE;
        for (c, q, h) in [(Some(0), None, None), (None, None, Some(0)), (Some(1), Some(1), None)] {
            assert_eq!(api.set_concurrency_limit(c, q, h).await.unwrap_err().code(), inv);
        }
        let held = lim
            .acquire_execution(crate::metrics::METHOD_TRACE_BLOCK, TraceWeight::Normal, far())
            .await
            .unwrap();
        api.set_concurrency_limit(Some(1), Some(15), None).await.unwrap();
        assert_eq!(lim.executing(), 1);
        drop(held);
        let addr = spawn("127.0.0.1:0".parse().unwrap(), Arc::clone(&lim), 16).unwrap();
        let got = post_raw(
            addr,
            r#"{"jsonrpc":"2.0","id":1,"method":"admin_getConcurrencyLimit","params":[]}"#.into(),
        )
        .await;
        assert_eq!(got["result"]["maxConcurrent"], serde_json::json!(1));
        let set = post_raw(
            addr,
            r#"{"jsonrpc":"2.0","id":2,"method":"admin_setConcurrencyLimit","params":[64,128,3]}"#
                .into(),
        )
        .await;
        assert_eq!(set["result"]["maxConcurrent"], serde_json::json!(64));
        assert_eq!(
            (lim.max_concurrent(), lim.max_queue(), lim.heavy_max_concurrent()),
            (64, 128, 3)
        );
    }
}
