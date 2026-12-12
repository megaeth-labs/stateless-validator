//! Stateless validator core library: EVM replay, SALT/MPT witnesses, chain spec, and pipeline.
#![cfg_attr(not(feature = "std"), no_std)]
#[cfg(not(feature = "std"))]
extern crate alloc as std;
pub mod chain_spec;
pub mod light_witness;
pub use light_witness::{LightWitness, LightWitnessExecutor, LightWitnessFromSalt};
pub mod evm_database;
pub use evm_database::{WitnessDatabase, WitnessDatabaseError, WitnessExternalEnv};
pub mod db;
pub use db::{
    BlockMeta, ChainStore, ContractStore, MissingDataKind, StoreError, StoreResult, StoreResultExt,
};
pub mod data_types;
pub use data_types::{PlainKey, PlainValue, collect_code_hashes, iter_code_hashes};
pub mod executor;
pub use executor::{
    BlockInput, ParentAnchor, ValidationError, ValidationOptions, ValidationStats, replay_block,
    validate_block, validate_block_deriving_updates,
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
