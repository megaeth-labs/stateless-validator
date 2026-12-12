use std::sync::atomic::{AtomicUsize, Ordering};

use jsonrpsee::{server::ServerHandle, types::ErrorObjectOwned};
use stateless_test_utils::{
    fixtures::TestFixtures,
    mock_rpc::{consistent_header, serve},
};

use super::*;
pub(crate) use crate::block_data_cache::test_support::{fixture_block_data, fixture_parts};
pub(crate) fn hanging_url() -> String {
    let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let url = format!("http://{}/", l.local_addr().unwrap());
    std::mem::forget(l);
    url
}
pub(crate) fn noop_contract_cache() -> Arc<ContractCache> {
    Arc::new(ContractCache::new(Arc::new(NoopContractStore) as Arc<dyn ContractStore>))
}
pub(crate) fn fixture_wire() -> (u64, B256, String, LightWitness) {
    let fx = TestFixtures::synthetic_shared();
    let (n, h) = fx.paired_blocks()[0];
    let sw = &fx.salt_witnesses[&h];
    let wire =
        stateless_common::encode_witness_response(sw, &fx.mpt_witness::<MptWitness>(&h)).unwrap();
    (n, h, wire, LightWitness::from(sw))
}
#[derive(Default)]
pub(crate) struct MockRpcHits {
    pub(crate) block_number: AtomicUsize,
    pub(crate) header_by_number: AtomicUsize,
    pub(crate) header_by_hash: AtomicUsize,
}
fn witness_not_generated() -> ErrorObjectOwned {
    ErrorObjectOwned::owned::<()>(-32602, "Failed to get witness: not generated yet", None)
}
pub(crate) async fn start_mock_rpc(tip: u64) -> (ServerHandle, String, Arc<MockRpcHits>) {
    let hits = Arc::new(MockRpcHits::default());
    let (h, u) = serve(hits.clone(), |m| {
        m.register_method("eth_getHeaderByNumber", move |p, c, _| {
            c.header_by_number.fetch_add(1, Ordering::Relaxed);
            let (tag,): (BlockNumberOrTag,) = p.parse().unwrap();
            Ok::<_, ErrorObjectOwned>(consistent_header(tag.as_number().unwrap_or(tip)))
        })
        .unwrap();
        m.register_method("eth_getHeaderByHash", move |p, c, _| {
            c.header_by_hash.fetch_add(1, Ordering::Relaxed);
            let (hash,): (B256,) = p.parse().unwrap();
            Ok::<_, ErrorObjectOwned>(alloy_rpc_types_eth::Header {
                hash,
                ..consistent_header(tip)
            })
        })
        .unwrap();
        m.register_method("eth_blockNumber", move |_, c, _| {
            c.block_number.fetch_add(1, Ordering::Relaxed);
            Ok::<_, ErrorObjectOwned>(format!("{tip:#x}"))
        })
        .unwrap();
    })
    .await;
    (h, u, hits)
}
pub(crate) async fn scripted_witness_rpc(
    misses: usize,
    wire: Option<String>,
) -> (ServerHandle, String, Arc<AtomicUsize>) {
    let hits = Arc::new(AtomicUsize::new(0));
    let (h, u) = serve((hits.clone(), wire), |m| {
        m.register_method("mega_getBlockWitness", move |_, (c, w), _| {
            let n = c.fetch_add(1, Ordering::Relaxed);
            match w {
                Some(w) if n >= misses => Ok(w.clone()),
                _ => Err(witness_not_generated()),
            }
        })
        .unwrap();
    })
    .await;
    (h, u, hits)
}
pub(crate) async fn block_and_witness_rpc(
    block: Block<Transaction>,
    wire: Option<String>,
) -> (ServerHandle, String) {
    serve((block, wire), |m| {
        m.register_method("eth_getBlockByHash", |_, (b, _), _| {
            Ok::<_, ErrorObjectOwned>(b.clone())
        })
        .unwrap();
        m.register_method("mega_getBlockWitness", |_, (_, w), _| {
            w.clone().ok_or_else(witness_not_generated)
        })
        .unwrap();
    })
    .await
}
pub(crate) async fn delayed_witness_rpc(
    delay: Duration,
    wire: String,
) -> (ServerHandle, String, Arc<AtomicUsize>) {
    let hits = Arc::new(AtomicUsize::new(0));
    let (h, u) = serve((hits.clone(), wire), |m| {
        m.register_async_method("mega_getBlockWitness", move |_, c, _| async move {
            c.0.fetch_add(1, Ordering::Relaxed);
            tokio::time::sleep(delay).await;
            Ok::<_, ErrorObjectOwned>(c.1.clone())
        })
        .unwrap();
    })
    .await;
    (h, u, hits)
}
