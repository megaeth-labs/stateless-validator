//! Shared jsonrpsee mock-upstream scaffolding.
use alloy_primitives::BlockHash;
use alloy_rpc_types_eth::Header;
use jsonrpsee::{
    RpcModule,
    server::{ServerBuilder, ServerConfig, ServerHandle},
};
pub async fn serve<Ctx: Send + Sync + 'static>(
    ctx: Ctx,
    register: impl FnOnce(&mut RpcModule<Ctx>),
) -> (ServerHandle, String) {
    serve_with_config(ServerConfig::default(), ctx, register).await
}
pub async fn serve_with_config<Ctx: Send + Sync + 'static>(
    config: ServerConfig,
    ctx: Ctx,
    register: impl FnOnce(&mut RpcModule<Ctx>),
) -> (ServerHandle, String) {
    let mut module = RpcModule::new(ctx);
    register(&mut module);
    let server = ServerBuilder::default().set_config(config).build("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}", server.local_addr().unwrap());
    (server.start(module), url)
}
pub fn header_stub(number: u64, hash: BlockHash) -> Header {
    Header {
        hash,
        inner: alloy_consensus::Header { number, ..Default::default() },
        ..Default::default()
    }
}
pub fn consistent_header(number: u64) -> Header {
    let inner = alloy_consensus::Header { number, ..Default::default() };
    Header { hash: inner.hash_slow(), inner, ..Default::default() }
}
pub fn parse_hex_u64(s: &str) -> u64 {
    u64::from_str_radix(s.strip_prefix("0x").unwrap_or(s), 16).unwrap()
}
