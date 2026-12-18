//! Stateless Validator Core Library
//!
//! Core building blocks for stateless block verification on MegaETH:
//! EVM execution, SALT witness cryptography, a generic chain-sync pipeline,
//! and the abstract storage / RPC traits that the rest of the workspace implements.
//!
//! ## Modules
//!
//! - [`light_witness`]: Fast witness deserialization (skips proof validation)
//! - [`evm_database`]: Witness-backed `DatabaseRef` for REVM
//! - [`db`]: Shared storage traits (`ChainStore`, `ContractStore`); scenario stores are bin-local
//! - [`data_types`]: SALT key/value encoding utilities
//! - [`executor`]: Block validation via EVM replay
//! - [`pipeline`]: Generic three-stage chain sync pipeline (fetch → process → advance) — requires
//!   `std` feature
//! - [`withdrawals`]: MPT witness verification for L2→L1 withdrawals

#![cfg_attr(not(feature = "std"), no_std)]

#[cfg(not(feature = "std"))]
extern crate alloc as std;

pub use mega_executor::{ChainConfig, GenesisError};
pub use mega_hardforks::{MegaHardfork, MegaHardforks};

pub mod light_witness;
pub use light_witness::{LightWitness, LightWitnessExecutor, LightWitnessFromSalt};
pub mod evm_database;
pub use evm_database::{WitnessDatabase, WitnessDatabaseError, WitnessExtEnvs, WitnessExternalEnv};
pub mod db;
pub use db::{
    BlockMeta, ChainStore, ContractStore, MissingDataKind, StoreError, StoreResult, StoreResultExt,
};
pub mod data_types;
pub use data_types::{PlainKey, PlainValue, collect_code_hashes, iter_code_hashes};
pub mod executor;
pub use executor::{
    BlockInput, ParentAnchor, TracedExecutor, ValidationError, ValidationOptions, ValidationStats,
    VerifiedWitness, replay_block, start_traced_executor, validate_block,
    validate_block_deriving_updates, validate_block_with_verified_witness,
};
#[cfg(feature = "std")]
pub mod pipeline;
#[cfg(feature = "std")]
pub use pipeline::{
    BisectResolver, BlockFetcher, BlockProcessor, DivergenceLookups, ErrorAction, PipelineConfig,
    PipelineHooks, PipelineOutcome, ProcessedBlock, ReorgEvent, ReorgResolution, ReorgResolver,
    block_fetcher, find_divergence_point, run_pipeline,
};
pub mod withdrawals;

/// Reads a Geth-style genesis JSON file and parses it into a validated [`ChainConfig`].
#[cfg(feature = "std")]
pub fn load_chain_config_from_file(path: impl AsRef<std::path::Path>) -> eyre::Result<ChainConfig> {
    let path = path.as_ref();
    let bytes =
        std::fs::read(path).map_err(|e| eyre::eyre!("read genesis {}: {e}", path.display()))?;
    ChainConfig::from_genesis_json(&bytes)
        .map_err(|e| eyre::eyre!("parse genesis {}: {e}", path.display()))
}
