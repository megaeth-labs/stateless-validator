//! Shared persistence traits and data types (`ContractStore`, `ChainStore`, `BlockMeta`).
use std::{boxed::Box, fmt, string::String, vec::Vec};

use alloy_primitives::{B256, BlockHash, BlockNumber, map::HashMap};
use revm::state::Bytecode;
use thiserror::Error;
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BlockMeta {
    pub block_number: BlockNumber,
    pub block_hash: BlockHash,
    pub post_state_root: B256,
    pub post_withdrawals_root: B256,
}
impl BlockMeta {
    pub fn from_header(h: &alloy_rpc_types_eth::Header) -> Self {
        Self::with_wr(h, h.withdrawals_root.unwrap_or_default())
    }
    pub fn try_from_header(h: &alloy_rpc_types_eth::Header) -> Option<Self> {
        h.withdrawals_root.map(|r| Self::with_wr(h, r))
    }
    fn with_wr(h: &alloy_rpc_types_eth::Header, post_withdrawals_root: B256) -> Self {
        Self {
            block_number: h.number,
            block_hash: h.hash,
            post_state_root: h.state_root,
            post_withdrawals_root,
        }
    }
}
#[derive(Debug, Error)]
pub enum StoreError {
    #[error(transparent)]
    Backend(Box<dyn core::error::Error + Send + Sync + 'static>),
    #[error("missing {kind} for block {block_hash}")]
    MissingData { kind: MissingDataKind, block_hash: BlockHash },
    #[error("corrupt data: {0}")]
    Corrupt(String),
}
pub type StoreResult<T> = core::result::Result<T, StoreError>;
pub trait StoreResultExt<T> {
    fn store_err(self) -> StoreResult<T>;
}
impl<T, E: core::error::Error + Send + Sync + 'static> StoreResultExt<T>
    for core::result::Result<T, E>
{
    fn store_err(self) -> StoreResult<T> {
        self.map_err(|e| StoreError::Backend(Box::new(e)))
    }
}
#[derive(Clone, Copy, Debug)]
pub enum MissingDataKind {
    Block,
    Witness,
}
impl fmt::Display for MissingDataKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Block => "block",
            Self::Witness => "witness",
        })
    }
}
pub type ContractLookup = (HashMap<B256, Bytecode>, Vec<B256>);
pub trait ContractStore: Send + Sync {
    fn get_contracts(&self, hashes: &[B256]) -> StoreResult<ContractLookup>;
    fn add_contracts(&self, codes: &[(B256, Bytecode)]) -> StoreResult<()>;
}
pub trait ChainStore: Send + Sync {
    fn get_canonical_tip(&self) -> StoreResult<Option<BlockMeta>>;
    fn get_anchor(&self) -> StoreResult<Option<BlockMeta>>;
    fn advance_chain(&self, blocks: &[BlockMeta]) -> StoreResult<()>;
    fn get_block_hash(&self, block_number: BlockNumber) -> StoreResult<Option<BlockHash>>;
    fn rollback_chain(&self, to_block: BlockNumber) -> StoreResult<()>;
    fn reset_to_anchor(&self, anchor: &BlockMeta) -> StoreResult<()>;
}

#[cfg(test)]
mod tests {
    use std::string::ToString;

    use super::*;
    #[derive(Debug)]
    struct TestErr(&'static str);
    impl fmt::Display for TestErr {
        fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
            f.write_str(self.0)
        }
    }
    impl core::error::Error for TestErr {}
    #[test]
    fn block_meta_and_store_errors() {
        let root = B256::from([0xCC; 32]);
        let mk = |wr| alloy_rpc_types_eth::Header {
            hash: BlockHash::from([0xAA; 32]),
            inner: alloy_consensus::Header {
                number: 7,
                state_root: B256::from([0xBB; 32]),
                withdrawals_root: wr,
                ..Default::default()
            },
            ..Default::default()
        };
        let meta = BlockMeta::from_header(&mk(Some(root)));
        assert_eq!(BlockMeta::try_from_header(&mk(Some(root))), Some(meta.clone()));
        assert_ne!(meta, BlockMeta { block_number: 8, ..meta.clone() });
        assert_eq!(
            (
                BlockMeta::from_header(&mk(None)).post_withdrawals_root,
                BlockMeta::try_from_header(&mk(None))
            ),
            (B256::ZERO, None)
        );
        assert_eq!(
            (MissingDataKind::Block.to_string(), MissingDataKind::Witness.to_string()),
            ("block".into(), "witness".into())
        );
        let err = StoreError::MissingData {
            kind: MissingDataKind::Witness,
            block_hash: BlockHash::from([0xAB; 32]),
        };
        assert!(err.to_string().contains("witness") && err.to_string().contains("0xab"));
        assert_eq!(StoreError::Corrupt("bad".into()).to_string(), "corrupt data: bad");
        assert_eq!(
            Err::<(), _>(TestErr("disk full")).store_err().unwrap_err().to_string(),
            "disk full"
        );
        assert_eq!(Ok::<_, TestErr>(42).store_err().unwrap(), 42);
    }
}
