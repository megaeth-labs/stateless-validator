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
    use eyre::WrapErr as _;

    let path = path.as_ref();
    let bytes = std::fs::read(path).wrap_err_with(|| format!("read genesis {}", path.display()))?;
    ChainConfig::from_genesis_json(&bytes)
        .wrap_err_with(|| format!("parse genesis {}", path.display()))
}

#[cfg(test)]
mod tests {
    use mega_hardforks::alloy_hardforks::ForkCondition;
    use stateless_test_utils::fixtures::TestFixtures;

    use super::*;

    /// Every fork the pinned `mega-evm` declares (`MegaHardfork::VARIANTS`) must be scheduled by
    /// the shipped mainnet genesis file, minus an explicit not-yet-scheduled allowlist.
    ///
    /// `ChainConfig::from_genesis_json` validates only the forks present in the file, and fixture
    /// replays only exercise currently-activated forks. A `mega-evm` bump introducing a new fork
    /// without its `<fork>Time` field in `test_data/mainnet/genesis.json` fails here at test time
    /// instead of silently passing and failing every block past the activation boundary.
    #[test]
    fn mainnet_genesis_schedules_every_canonical_hardfork() {
        // Forks mainnet has deliberately not scheduled yet — empty today, every fork through
        // Rex6 is live. Once a listed fork lands in genesis, the assertion below demands removing
        // it here so the allowlist cannot rot into shadowing the check.
        const NOT_YET_SCHEDULED: &[MegaHardfork] = &[];

        let config = TestFixtures::mainnet_shared()
            .load_chain_config()
            .expect("load mainnet genesis config");
        let canonical = ChainConfig::mainnet();

        for &fork in MegaHardfork::VARIANTS {
            let activation = config.mega_fork_activation(fork);
            let is_scheduled = matches!(activation, ForkCondition::Timestamp(_));
            assert_eq!(
                is_scheduled,
                !NOT_YET_SCHEDULED.contains(&fork),
                "mainnet genesis hardfork mismatch for {fork} (activation: {activation:?}); \
                 add its genesis field or update NOT_YET_SCHEDULED"
            );
            assert_eq!(
                activation,
                canonical.mega_fork_activation(fork),
                "mainnet genesis timestamp for {fork} drifted from ChainConfig::mainnet()"
            );
        }
        assert_eq!(
            config.sequencer_registry_config(),
            canonical.sequencer_registry_config(),
            "mainnet genesis Rex5 registry params drifted from ChainConfig::mainnet()"
        );
        assert_eq!(
            config.sequencer_registry_rex6_config(),
            canonical.sequencer_registry_rex6_config(),
            "mainnet genesis Rex6 registry params drifted from ChainConfig::mainnet()"
        );
    }

    #[cfg(feature = "std")]
    #[test]
    fn load_chain_config_from_file_preserves_error_sources() {
        struct RemoveOnDrop(std::path::PathBuf);
        impl Drop for RemoveOnDrop {
            fn drop(&mut self) {
                let _ = std::fs::remove_file(&self.0);
            }
        }

        let unique = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .expect("system clock after unix epoch")
            .as_nanos();
        let bad_path = std::env::temp_dir()
            .join(format!("stateless-core-bad-genesis-{}-{unique}.json", std::process::id()));
        let _cleanup = RemoveOnDrop(bad_path.clone());
        std::fs::write(&bad_path, b"{not valid json").expect("write malformed genesis fixture");

        let parse_err =
            load_chain_config_from_file(&bad_path).expect_err("malformed JSON must fail");
        assert!(
            matches!(parse_err.downcast_ref::<GenesisError>(), Some(GenesisError::Json(_))),
            "expected GenesisError::Json in error chain, got: {parse_err:?}"
        );

        let missing_path = std::env::temp_dir()
            .join(format!("stateless-core-missing-genesis-{}-{unique}.json", std::process::id()));
        let io_err =
            load_chain_config_from_file(&missing_path).expect_err("missing genesis file must fail");
        assert!(
            io_err.downcast_ref::<std::io::Error>().is_some(),
            "expected std::io::Error in error chain, got: {io_err:?}"
        );
    }
}
