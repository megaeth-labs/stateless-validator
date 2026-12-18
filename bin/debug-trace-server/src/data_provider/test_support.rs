use std::sync::atomic::{AtomicUsize, Ordering};

use alloy_consensus::{Transaction as _, transaction::Recovered};
use alloy_primitives::{Sealed, TxKind, b256};
use alloy_rpc_types_eth::BlockTransactions;
use jsonrpsee::{server::ServerHandle, types::ErrorObjectOwned};
use op_alloy_consensus::{OpTxEnvelope, TxDeposit};
use op_alloy_network::TransactionResponse;
use stateless_core::chain_spec::ChainSpec;
use stateless_test_utils::{
    fixtures::TestFixtures,
    mock_rpc::{consistent_header, serve},
};

use super::*;

/// URL of a bound-but-never-answering listener, leaked so connects hang (instead of
/// failing fast) for the process lifetime.
pub(crate) fn hanging_url() -> String {
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let url = format!("http://{}/", listener.local_addr().unwrap());
    std::mem::forget(listener);
    url
}

/// An empty contract cache over the no-op store.
pub(crate) fn noop_contract_cache() -> Arc<ContractCache> {
    Arc::new(ContractCache::new(Arc::new(NoopContractStore) as Arc<dyn ContractStore>))
}

pub(crate) use crate::block_data_cache::test_support::{fixture_block_data, fixture_parts};

/// A captured mainnet block and the index of its successful keyless deployment.
pub(crate) fn keyless_fixture() -> (ChainSpec, BlockData, usize) {
    let fixtures = TestFixtures::mainnet_shared();
    let block_hash = fixtures.block_numbers[&7_487_457];
    let block = fixtures.blocks[&block_hash].clone();
    let tx_hash = b256!("6e5db13e705447ed3c5d8bb8a875a3429a532e583abbfb1390b0ece26d17081e");
    let tx_index = block
        .transactions
        .as_transactions()
        .expect("full fixture transactions")
        .iter()
        .position(|tx| tx.inner.tx_hash() == tx_hash)
        .expect("keyless deployment in fixture");

    let witness = LightWitness::from(&fixtures.salt_witnesses[&block_hash]);
    let data = BlockData::new(block, witness, fixtures.contracts.clone());
    let chain_spec = ChainSpec::from_genesis(fixtures.load_genesis().expect("fixture genesis"));
    (chain_spec, data, tx_index)
}

/// [`keyless_fixture`]'s block reduced to `copies` of its deployment, as deposits so they carry no
/// nonce to advance. The first one deploys. The others find the address occupied and are turned
/// down before their constructor starts.
pub(crate) fn keyless_deployments(copies: u8) -> (ChainSpec, BlockData) {
    let (chain_spec, mut data, tx_index) = keyless_fixture();
    let BlockTransactions::Full(txs) = &mut data.block.transactions else {
        panic!("full fixture transactions");
    };
    let captured = txs.swap_remove(tx_index);
    let sender = captured.inner.inner.signer();
    let deposit = |copy| {
        let hash = B256::with_last_byte(copy);
        let deposit = TxDeposit {
            source_hash: hash,
            from: sender,
            to: TxKind::Call(captured.inner.to().expect("a call to KeylessDeploy")),
            gas_limit: captured.inner.gas_limit(),
            input: captured.inner.input().clone(),
            ..Default::default()
        };
        let mut tx = captured.clone();
        tx.inner.inner = Recovered::new_unchecked(
            OpTxEnvelope::Deposit(Sealed::new_unchecked(deposit, hash)),
            sender,
        );
        tx
    };
    *txs = (0..copies).map(deposit).collect();
    (chain_spec, data)
}

/// The first paired synthetic block — the one [`fixture_block_data`] uses — as
/// `(number, hash, wire response, light witness)`, encoded with the production wire
/// format.
pub(crate) fn fixture_wire() -> (u64, B256, String, LightWitness) {
    let fixtures = TestFixtures::synthetic_shared();
    let (number, hash) = fixtures.paired_blocks().into_iter().next().expect("paired fixture");
    let salt = &fixtures.salt_witnesses[&hash];
    let mpt: MptWitness = fixtures.mpt_witness(&hash);
    let wire =
        stateless_common::encode_witness_response(salt, &mpt).expect("encode fixture witness");
    (number, hash, wire, LightWitness::from(salt))
}

/// Per-method call counters for [`start_mock_rpc`], so round-trip-shape tests can
/// assert which upstream calls a path made (and which it skipped).
#[derive(Default)]
pub(crate) struct MockRpcHits {
    /// `eth_blockNumber` calls (the tip seed).
    pub(crate) block_number: AtomicUsize,
    /// `eth_getHeaderByNumber` calls (numeric or tag).
    pub(crate) header_by_number: AtomicUsize,
    /// `eth_getHeaderByHash` calls (the fetch pipeline's number discovery).
    pub(crate) header_by_hash: AtomicUsize,
}

/// The simulated generator's "witness not generated yet" miss, shared by every mock
/// witness source so the tests model one upstream wire shape.
fn witness_not_generated() -> ErrorObjectOwned {
    ErrorObjectOwned::owned::<()>(-32602, "Failed to get witness: not generated yet", None)
}

/// Serves `eth_getHeaderByNumber` (numeric hex or the `latest`/`finalized`/`safe`
/// tags, tags answering at `tip`), `eth_getHeaderByHash` (a `tip` header, enough for
/// paths that only read the number), and `eth_blockNumber` with `tip` — counting every
/// call per method in [`MockRpcHits`].
pub(crate) async fn start_mock_rpc(tip: u64) -> (ServerHandle, String, Arc<MockRpcHits>) {
    let hits = Arc::new(MockRpcHits::default());
    let (handle, url) = serve(hits.clone(), |module| {
        module
            .register_method("eth_getHeaderByNumber", move |params, hits, _| {
                hits.header_by_number.fetch_add(1, Ordering::Relaxed);
                // Parse as the client's own wire type so the mock can't drift from it.
                let (tag,): (BlockNumberOrTag,) = params.parse().unwrap();
                assert_ne!(
                    tag,
                    BlockNumberOrTag::Pending,
                    "pending tag must be mapped to latest before hitting upstream"
                );
                let n = tag.as_number().unwrap_or(tip);
                Ok::<_, ErrorObjectOwned>(consistent_header(n))
            })
            .unwrap();
        module
            .register_method("eth_getHeaderByHash", move |params, hits, _| {
                hits.header_by_hash.fetch_add(1, Ordering::Relaxed);
                // Echo the requested hash (the client cross-checks it against the
                // request); the content is a `tip` header, enough for number discovery.
                let (hash,): (B256,) = params.parse().unwrap();
                let header = alloy_rpc_types_eth::Header { hash, ..consistent_header(tip) };
                Ok::<_, ErrorObjectOwned>(header)
            })
            .unwrap();
        module
            .register_method("eth_blockNumber", move |_params, hits, _| {
                hits.block_number.fetch_add(1, Ordering::Relaxed);
                Ok::<_, ErrorObjectOwned>(format!("{tip:#x}"))
            })
            .unwrap();
    })
    .await;
    (handle, url, hits)
}

/// Serves `mega_getBlockWitness`: "not generated yet" errors for the first
/// `misses_before_serve` calls, then `wire` forever (always errors when `wire` is
/// `None`), counting every call.
pub(crate) async fn scripted_witness_rpc(
    misses_before_serve: usize,
    wire: Option<String>,
) -> (ServerHandle, String, Arc<AtomicUsize>) {
    let hits = Arc::new(AtomicUsize::new(0));
    let (handle, url) = serve((hits.clone(), wire), |module| {
        module
            .register_method("mega_getBlockWitness", move |_p, (hits, wire), _| {
                let call = hits.fetch_add(1, Ordering::Relaxed);
                match wire {
                    Some(wire) if call >= misses_before_serve => Ok(wire.clone()),
                    _ => Err(witness_not_generated()),
                }
            })
            .unwrap();
    })
    .await;
    (handle, url, hits)
}

/// Serves `eth_getBlockByHash` with `block`, ignoring the requested hash, and
/// `mega_getBlockWitness` with `wire`: `Some` serves it whatever keys are asked —
/// a witness source that resolves by number alone with no hash filter — while
/// `None` always misses, like a real hash-filtering source facing keys it cannot
/// match.
pub(crate) async fn block_and_witness_rpc(
    block: Block<Transaction>,
    wire: Option<String>,
) -> (ServerHandle, String) {
    serve((block, wire), |module| {
        module
            .register_method("eth_getBlockByHash", |_p, (block, _), _| {
                Ok::<_, ErrorObjectOwned>(block.clone())
            })
            .unwrap();
        module
            .register_method("mega_getBlockWitness", |_p, (_, wire), _| {
                wire.clone().ok_or_else(witness_not_generated)
            })
            .unwrap();
    })
    .await
}

/// Serves `wire` after `delay` on every call — a healthy-but-slow witness endpoint.
pub(crate) async fn delayed_witness_rpc(
    delay: Duration,
    wire: String,
) -> (ServerHandle, String, Arc<AtomicUsize>) {
    let hits = Arc::new(AtomicUsize::new(0));
    let (handle, url) = serve((hits.clone(), wire), |module| {
        module
            .register_async_method("mega_getBlockWitness", move |_p, ctx, _| async move {
                ctx.0.fetch_add(1, Ordering::Relaxed);
                tokio::time::sleep(delay).await;
                Ok::<_, ErrorObjectOwned>(ctx.1.clone())
            })
            .unwrap();
    })
    .await;
    (handle, url, hits)
}
