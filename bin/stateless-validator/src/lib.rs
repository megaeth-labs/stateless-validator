//! Stateless validator binary crate library surface.
//!
//! Exposes the items used by the binary entrypoint ([`main.rs`](../main/index.html))
//! and the integration tests under `tests/`. Internals stay `pub(crate)`.

pub(crate) mod anchor;
pub(crate) mod app;
pub(crate) mod chain_sync;
#[cfg(feature = "kona")]
pub mod kona_replay;
pub(crate) mod metrics;
pub(crate) mod r2_witness;
pub mod replay;
pub(crate) mod runner;
pub(crate) mod validator_db;

#[cfg(feature = "kona")]
pub use app::run_kona;
pub use app::{CommandLineArgs, VALIDATOR_DB_FILENAME, load_or_create_chain_spec, run};
pub use chain_sync::{ValidationTask, ValidatorFetcher, ValidatorHooks, ValidatorProcessor};
#[cfg(feature = "kona")]
pub use kona_replay::{KonaReplayError, KonaValidator};
pub use r2_witness::{R2WitnessClient, R2WitnessError};
pub use runner::run_with_signals;
pub use validator_db::ValidatorDB;

/// Fixtures shared by the unit tests of several modules.
#[cfg(test)]
pub(crate) mod test_support {
    use alloy_primitives::{B256, BlockHash};
    use stateless_core::db::BlockMeta;
    use stateless_db::DEFAULT_MAX_CHAIN_LENGTH;

    use crate::ValidatorDB;

    /// A fresh `ValidatorDB` in a temp dir, with the default canonical-chain retention. Keep the
    /// `TempDir` alive as long as the store.
    pub(crate) fn temp_store() -> (tempfile::TempDir, ValidatorDB) {
        temp_store_retaining(DEFAULT_MAX_CHAIN_LENGTH)
    }

    /// [`temp_store`], retaining at most `max_chain_length` canonical-chain rows.
    pub(crate) fn temp_store_retaining(max_chain_length: u64) -> (tempfile::TempDir, ValidatorDB) {
        let dir = tempfile::tempdir().unwrap();
        let store =
            ValidatorDB::with_max_chain_length(dir.path().join("test.redb"), max_chain_length)
                .unwrap();
        (dir, store)
    }

    /// A deterministic `BlockMeta` derived from `num` alone.
    pub(crate) fn make_block_meta(num: u64) -> BlockMeta {
        BlockMeta {
            block_number: num,
            block_hash: BlockHash::from([num as u8; 32]),
            post_state_root: B256::from([(num.wrapping_add(100)) as u8; 32]),
            post_withdrawals_root: B256::from([(num.wrapping_add(200)) as u8; 32]),
        }
    }
}
