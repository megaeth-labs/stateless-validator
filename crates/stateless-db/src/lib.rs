//! Shared redb persistence layer for stateless validation.
//!
//! Provides [`RedbStore`], the common redb-backed chain and contract store composed by both
//! `ValidatorDB` (stateless-validator) and `ServerDB` (debug-trace-server), along with the
//! bincode+lz4 codec helpers ([`encode_to_vec`] / [`decode_from_slice`]) and [`ContractCache`],
//! an in-memory write-through cache backed by any [`stateless_core::db::ContractStore`].

pub mod cache;
pub mod serialize;
mod store;
mod tables;

pub use cache::{ContractCache, bytecode_weight};
pub use serialize::{decode_from_slice, encode_to_vec};
pub use store::{RedbStore, ValidatedChain};
pub use tables::DEFAULT_MAX_CHAIN_LENGTH;
