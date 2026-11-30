//! Approximate byte-size estimation for witness payloads.
//!
//! Avoids round-tripping through serialization by computing sizes from the
//! in-memory layout. Used by metrics reporting in both the RPC client
//! (`on_witness_fetch`) and the trace server's data provider.

use salt::{SaltKey, SaltValue, SaltWitness};
use stateless_core::{LightWitness, LightWitnessExecutor, withdrawals::MptWitness};

/// Per-entry size of a SALT key-value pair, derived from the type layout so a `salt` bump
/// that grows `SaltKey`/`SaltValue` is picked up automatically — this constant no longer
/// only feeds metrics, it also enforces the block-data cache's byte budget. Map-node
/// overhead is deliberately excluded.
const SALT_KV_BYTES: usize = size_of::<(SaltKey, Option<SaltValue>)>();

/// Per-entry size of a [`LightWitnessExecutor`] direct-lookup entry, excluding the plain-key
/// bytes it owns: derived from the type layout like [`SALT_KV_BYTES`], map-node overhead
/// likewise excluded.
const LOOKUP_ENTRY_BYTES: usize = size_of::<(Vec<u8>, SaltKey)>();

/// Per-commitment size for SALT parent commitments (64 bytes).
const SALT_COMMITMENT_BYTES: usize = 64;

/// Fixed overhead of the aggregated IPA multipoint proof (~576 bytes).
const SALT_IPA_PROOF_BYTES: usize = 576;

/// Per-level metadata size inside the SALT proof (5 bytes).
const SALT_LEVEL_BYTES: usize = 5;

/// Fixed `storage_root` size inside an MPT witness (32 bytes).
const MPT_STORAGE_ROOT_BYTES: usize = 32;

/// Size breakdown for a `(SaltWitness, MptWitness)` pair.
///
/// Each field is an approximation derived from the in-memory layout
/// constants above, not a serialized byte count.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct WitnessSizeBreakdown {
    /// Estimated total SALT witness size (KVs + proof).
    pub salt_size: usize,
    /// Number of key-value entries in the SALT witness.
    pub kvs_count: usize,
    /// Subtotal of just the KV portion of the SALT witness.
    pub salt_kvs_size: usize,
    /// Estimated MPT witness size.
    pub mpt_size: usize,
}

impl WitnessSizeBreakdown {
    /// Computes the breakdown for the given witness pair.
    pub fn new(salt: &SaltWitness, mpt: &MptWitness) -> Self {
        Self::from_counts(
            salt.kvs.len(),
            salt.proof.parents_commitments.len(),
            salt.proof.levels.len(),
            mpt,
        )
    }

    /// Computes the breakdown for a light-decoded witness.
    ///
    /// A [`LightWitness`] never materializes the parent commitments, so their
    /// contribution is unknowable here and `salt_size` is a lower bound
    /// (KVs + levels + the fixed IPA overhead). Use only for observability on
    /// light-decode paths; full-decode paths should keep [`Self::new`].
    pub fn new_light(light: &LightWitness, mpt: &MptWitness) -> Self {
        Self::from_counts(light.kvs.len(), 0, light.levels.len(), mpt)
    }

    /// Shared assembly from entry counts plus the MPT byte sum.
    fn from_counts(kvs_count: usize, commitments: usize, levels: usize, mpt: &MptWitness) -> Self {
        let salt_kvs_size = kvs_count * SALT_KV_BYTES;
        let proof_size =
            commitments * SALT_COMMITMENT_BYTES + SALT_IPA_PROOF_BYTES + levels * SALT_LEVEL_BYTES;
        let salt_size = salt_kvs_size + proof_size;
        let mpt_size = MPT_STORAGE_ROOT_BYTES + mpt.state.iter().map(|b| b.len()).sum::<usize>();
        Self { salt_size, kvs_count, salt_kvs_size, mpt_size }
    }

    /// Sum of `salt_size + mpt_size`.
    pub fn total(&self) -> usize {
        self.salt_size + self.mpt_size
    }
}

/// Approximate in-memory footprint of a [`LightWitness`] alone (KV entries + level map).
///
/// Unlike [`WitnessSizeBreakdown`], this needs no `MptWitness` and carries no fixed IPA
/// term: a light witness holds no proof in memory. Suitable for byte-weighing caches that
/// retain the witness without its MPT counterpart.
pub fn light_witness_memory_bytes(light: &LightWitness) -> usize {
    light_witness_counts_memory_bytes(light.kvs.len(), light.levels.len())
}

fn light_witness_counts_memory_bytes(kvs_len: usize, levels_len: usize) -> usize {
    kvs_len * SALT_KV_BYTES + levels_len * SALT_LEVEL_BYTES
}

/// Approximate in-memory footprint of a [`LightWitnessExecutor`]: the wrapped
/// [`LightWitness`] plus the direct-lookup table built beside it.
///
/// Use this, not [`light_witness_memory_bytes`], when weighing a witness that is retained in
/// its execution form.
pub fn light_witness_executor_memory_bytes(executor: &LightWitnessExecutor) -> usize {
    let lookup_table: usize = executor.plain_keys().map(|k| k.len() + LOOKUP_ENTRY_BYTES).sum();
    light_witness_counts_memory_bytes(executor.kvs_len(), executor.levels_len()) + lookup_table
}

#[cfg(test)]
mod tests {
    use stateless_test_utils::fixtures::TestFixtures;

    use super::*;

    /// The executor footprint is the wrapped witness plus a non-empty lookup table, so a
    /// cache weighing retained executors charges the table and not just the witness maps.
    #[test]
    fn executor_footprint_charges_the_lookup_table() {
        let fixtures = TestFixtures::mainnet_shared();
        let (_, hash) = fixtures.paired_blocks().into_iter().next().expect("paired fixture");
        let light = LightWitness::from(&fixtures.salt_witnesses[&hash]);
        let light_bytes = light_witness_memory_bytes(&light);
        let executor = LightWitnessExecutor::from(light);

        assert!(
            light_witness_executor_memory_bytes(&executor) > light_bytes,
            "a fixture witness must populate the lookup table"
        );
    }

    /// `new_light` must agree with the full breakdown on everything except
    /// the parent-commitments term it cannot know: same kv count and MPT
    /// size, and a salt_size that is exactly the full figure minus the
    /// commitments contribution.
    #[test]
    fn light_breakdown_is_the_documented_lower_bound() {
        let fixtures = TestFixtures::mainnet_shared();
        let (_, hash) = fixtures.paired_blocks().into_iter().next().expect("paired fixture");
        let salt = &fixtures.salt_witnesses[&hash];
        let mpt: MptWitness = fixtures.mpt_witness(&hash);
        let light = LightWitness::from(salt);

        let full = WitnessSizeBreakdown::new(salt, &mpt);
        let lower = WitnessSizeBreakdown::new_light(&light, &mpt);

        assert_eq!(lower.kvs_count, full.kvs_count);
        assert_eq!(lower.salt_kvs_size, full.salt_kvs_size);
        assert_eq!(lower.mpt_size, full.mpt_size);
        assert_eq!(
            full.salt_size - lower.salt_size,
            salt.proof.parents_commitments.len() * SALT_COMMITMENT_BYTES,
            "the gap must be exactly the commitments term"
        );
        assert!(lower.total() <= full.total());
    }

    /// The witness-only footprint is the light breakdown's salt terms without the fixed IPA
    /// overhead (which only exists in serialized proofs, not in a retained light witness).
    #[test]
    fn light_witness_memory_bytes_is_the_kv_and_level_terms() {
        let fixtures = TestFixtures::mainnet_shared();
        let (_, hash) = fixtures.paired_blocks().into_iter().next().expect("paired fixture");
        let salt = &fixtures.salt_witnesses[&hash];
        let mpt: MptWitness = fixtures.mpt_witness(&hash);
        let light = LightWitness::from(salt);

        let lower = WitnessSizeBreakdown::new_light(&light, &mpt);
        assert_eq!(light_witness_memory_bytes(&light), lower.salt_size - SALT_IPA_PROOF_BYTES);
        assert!(light_witness_memory_bytes(&light) > 0);
    }
}
