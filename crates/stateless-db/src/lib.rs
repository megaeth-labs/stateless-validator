//! Shared redb persistence layer (`RedbStore`, bincode+lz4 codec, `ContractCache`).
pub mod cache;
pub mod serialize;
mod store;
pub use cache::{ContractCache, bytecode_weight};
pub use serialize::{decode_from_slice, encode_to_vec};
pub use store::{DEFAULT_MAX_CHAIN_LENGTH, RedbStore, ValidatedChain};
/// Forwards `ContractStore`, `ChainStore`, and `DivergenceLookups` to an inner `RedbStore` field.
#[macro_export]
macro_rules! delegate_redb_store {
    ($ty:ty, $f:ident) => {
        const _: () = {
            use alloy_primitives::{B256, BlockHash, BlockNumber};
            use revm::state::Bytecode;
            use stateless_core::{
                DivergenceLookups,
                db::{BlockMeta, ChainStore, ContractLookup, ContractStore, StoreResult},
            };
            impl ContractStore for $ty {
                fn get_contracts(&self, h: &[B256]) -> StoreResult<ContractLookup> {
                    self.$f.get_contracts(h)
                }
                fn add_contracts(&self, c: &[(B256, Bytecode)]) -> StoreResult<()> {
                    self.$f.add_contracts(c)
                }
            }
            impl ChainStore for $ty {
                fn get_canonical_tip(&self) -> StoreResult<Option<BlockMeta>> {
                    self.$f.get_canonical_tip()
                }
                fn get_anchor(&self) -> StoreResult<Option<BlockMeta>> {
                    self.$f.get_anchor()
                }
                fn advance_chain(&self, b: &[BlockMeta]) -> StoreResult<()> {
                    self.$f.advance_chain(b)
                }
                fn get_block_hash(&self, n: BlockNumber) -> StoreResult<Option<BlockHash>> {
                    self.$f.get_block_hash(n)
                }
                fn rollback_chain(&self, to: BlockNumber) -> StoreResult<()> {
                    self.$f.rollback_chain(to)
                }
                fn reset_to_anchor(&self, a: &BlockMeta) -> StoreResult<()> {
                    self.$f.reset_to_anchor(a)
                }
            }
            impl DivergenceLookups for $ty {
                fn get_hash(&self, n: BlockNumber) -> StoreResult<Option<BlockHash>> {
                    self.$f.get_hash(n)
                }
                fn get_earliest(&self) -> StoreResult<Option<(BlockNumber, BlockHash)>> {
                    self.$f.get_earliest()
                }
            }
        };
    };
}
