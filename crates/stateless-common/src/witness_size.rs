//! Approximate in-memory byte-size estimation for witness payloads.
use salt::{SaltKey, SaltValue, SaltWitness};
use stateless_core::{LightWitness, LightWitnessExecutor, withdrawals::MptWitness};
const SALT_KV_BYTES: usize = size_of::<(SaltKey, Option<SaltValue>)>();
const LOOKUP_ENTRY_BYTES: usize = size_of::<(Vec<u8>, SaltKey)>();
const SALT_COMMITMENT_BYTES: usize = 64;
const SALT_IPA_PROOF_BYTES: usize = 576;
const SALT_LEVEL_BYTES: usize = 5;
const MPT_STORAGE_ROOT_BYTES: usize = 32;
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct WitnessSizeBreakdown {
    pub salt_size: usize,
    pub kvs_count: usize,
    pub salt_kvs_size: usize,
    pub mpt_size: usize,
}
impl WitnessSizeBreakdown {
    pub fn new(salt: &SaltWitness, mpt: &MptWitness) -> Self {
        Self::from_counts(
            salt.kvs.len(),
            salt.proof.parents_commitments.len(),
            salt.proof.levels.len(),
            mpt,
        )
    }
    pub fn new_light(light: &LightWitness, mpt: &MptWitness) -> Self {
        Self::from_counts(light.kvs.len(), 0, light.levels.len(), mpt)
    }
    pub fn new_light_executor(exec: &LightWitnessExecutor, mpt: &MptWitness) -> Self {
        Self::from_counts(exec.kvs_len(), 0, exec.levels_len(), mpt)
    }
    fn from_counts(kvs_count: usize, commitments: usize, levels: usize, mpt: &MptWitness) -> Self {
        let salt_kvs_size = kvs_count * SALT_KV_BYTES;
        let salt_size = salt_kvs_size +
            commitments * SALT_COMMITMENT_BYTES +
            SALT_IPA_PROOF_BYTES +
            levels * SALT_LEVEL_BYTES;
        let mpt_size = MPT_STORAGE_ROOT_BYTES + mpt.state.iter().map(|b| b.len()).sum::<usize>();
        Self { salt_size, kvs_count, salt_kvs_size, mpt_size }
    }
    pub fn total(&self) -> usize {
        self.salt_size + self.mpt_size
    }
}
pub fn light_witness_memory_bytes(light: &LightWitness) -> usize {
    light.kvs.len() * SALT_KV_BYTES + light.levels.len() * SALT_LEVEL_BYTES
}
pub fn light_witness_executor_memory_bytes(exec: &LightWitnessExecutor) -> usize {
    let lookup: usize = exec.plain_keys().map(|k| k.len() + LOOKUP_ENTRY_BYTES).sum();
    exec.kvs_len() * SALT_KV_BYTES + exec.levels_len() * SALT_LEVEL_BYTES + lookup
}

#[cfg(test)]
mod tests {
    use stateless_test_utils::fixtures::TestFixtures;

    use super::*;
    #[test]
    fn size_breakdowns_and_executor_footprint() {
        let fx = TestFixtures::mainnet_shared();
        let (_, hash) = fx.paired_blocks()[0];
        let (salt, mpt) = (&fx.salt_witnesses[&hash], fx.mpt_witness::<MptWitness>(&hash));
        let light = LightWitness::from(salt);
        let (full, lower) =
            (WitnessSizeBreakdown::new(salt, &mpt), WitnessSizeBreakdown::new_light(&light, &mpt));
        assert_eq!(
            (lower.kvs_count, lower.salt_kvs_size, lower.mpt_size),
            (full.kvs_count, full.salt_kvs_size, full.mpt_size)
        );
        assert_eq!(
            full.salt_size - lower.salt_size,
            salt.proof.parents_commitments.len() * SALT_COMMITMENT_BYTES
        );
        let lb = light_witness_memory_bytes(&light);
        assert!(lower.total() <= full.total() && lb == lower.salt_size - SALT_IPA_PROOF_BYTES);
        assert!(light_witness_executor_memory_bytes(&LightWitnessExecutor::from(light)) > lb);
    }
}
