//! Witness-backed database for stateless EVM execution.
//!
//! The `WitnessDatabase` implements `revm::DatabaseRef` to provide state data from
//! a block witness rather than a full blockchain database, enabling stateless block
//! validation.

use std::{
    format,
    string::{String, ToString},
};

use alloy_consensus::Header;
use alloy_eips::eip2935::{HISTORY_SERVE_WINDOW, HISTORY_STORAGE_ADDRESS};
use alloy_primitives::{Address, B256, BlockNumber, map::HashMap};
use mega_evm::{ExternalEnvFactory, ExternalEnvs, OracleEnv, SaltEnv};
use revm::{
    DatabaseRef,
    database::DBErrorMarker,
    primitives::{Bytes, KECCAK_EMPTY, U256},
    state::{AccountInfo, Bytecode},
};
use salt::{
    BucketId, BucketMeta, EphemeralSaltState, METADATA_KEYS_RANGE, SaltKey, SaltValue, SaltWitness,
    hasher, traits::StateReader, try_bucket_id_from_metadata_key,
};
use tracing::trace;

use crate::{
    data_types::{PlainKey, PlainValue},
    light_witness::{LightWitness, LightWitnessExecutor},
};

/// Error type for witness database operations
#[derive(Debug, Clone, thiserror::Error)]
#[error("{0}")]
pub struct WitnessDatabaseError(pub String);
impl DBErrorMarker for WitnessDatabaseError {}

/// REVM database backed by witness data for partial stateless execution.
///
/// This database enables stateless block validation by combining a compact witness
/// with local bytecode cache. Instead of requiring full pre-state (which would be
/// prohibitively large), it uses a hybrid approach:
///
/// **From Witness:**
/// - Account balances, nonces, and code hashes
/// - Storage slot values for touched accounts
/// - Historical block hashes (via EIP-2935 Historical Block Hashes From State)
/// - State proofs for cryptographic verification
///
/// **From RPC:**
/// - Contract bytecode (fetched on-demand and cached locally)
///
/// This partial stateless approach dramatically reduces DA bandwidth compared to
/// a pure stateless approach, while still enabling complete block validation through
/// cryptographic proofs in the witness.
///
/// # Type Parameter
/// * `W` - The witness type implementing `StateReader`. Can be `salt::Witness` for standard
///   witnesses or `LightWitnessExecutor` for fast deserialized witnesses.
#[derive(Debug)]
pub struct WitnessDatabase<'a, W> {
    /// The block header containing number, parent hash, and other metadata
    pub header: &'a Header,
    /// Compact witness containing state subset and cryptographic proofs
    pub witness: &'a W,
    /// Contract bytecode cache, pre-populated before execution starts.
    /// Values are plain `Bytecode`, which is already internally reference-counted, so the cache
    /// and any cloned `BlockData` share one allocation without an outer `Arc`. revm's trait
    /// demands an owned `Bytecode`, so the `DatabaseRef` impls clone (a cheap refcount bump) at
    /// the read boundary.
    pub contracts: &'a HashMap<B256, Bytecode>,
}

impl<'a, W> WitnessDatabase<'a, W>
where
    W: StateReader,
    W::Error: core::fmt::Display,
{
    /// Get the witness entry for the given plain key.
    ///
    /// Returns the whole `SaltValue` (an inline array) instead of going through salt's
    /// `plain_value()`, which heap-allocates a copy of the value bytes on every read —
    /// this lookup runs once per unique account/slot touched during block replay.
    /// Callers decode from `.value()` in place.
    fn find(&self, plain_key: &[u8]) -> Result<Option<SaltValue>, WitnessDatabaseError> {
        EphemeralSaltState::new(self.witness)
            .find(plain_key)
            .map(|found| found.map(|(_, salt_value)| salt_value))
            .map_err(|e| WitnessDatabaseError(e.to_string()))
    }
}

impl<'a, W> DatabaseRef for WitnessDatabase<'a, W>
where
    W: StateReader,
    W::Error: core::fmt::Display,
{
    type Error = WitnessDatabaseError;

    /// Provides basic account information from the witness
    fn basic_ref(&self, address: Address) -> Result<Option<AccountInfo>, Self::Error> {
        trace!(?address, "basic_ref");

        let salt_value = self.find(PlainKey::account_key_bytes(&address))?;

        match salt_value.and_then(|v| match PlainValue::decode(v.value()) {
            PlainValue::Account(acc) => Some(acc),
            _ => None,
        }) {
            Some(acc) => {
                let code = acc.codehash.and_then(|hash| self.contracts.get(&hash)).cloned();
                Ok(Some(AccountInfo {
                    balance: acc.balance,
                    nonce: acc.nonce,
                    code_hash: acc.codehash.unwrap_or(KECCAK_EMPTY),
                    code,
                    // Witness state is keyed by address only; the id-based storage
                    // lookup fast path is never used.
                    account_id: None,
                }))
            }
            None => Ok(None),
        }
    }

    /// Provides contract bytecode by its hash
    fn code_by_hash_ref(&self, code_hash: B256) -> Result<Bytecode, Self::Error> {
        trace!(?code_hash, "code_by_hash_ref");

        if code_hash == KECCAK_EMPTY {
            return Ok(Bytecode::new_raw(Bytes::new()));
        }
        self.contracts
            .get(&code_hash)
            .cloned()
            .ok_or_else(|| WitnessDatabaseError("Code not found".to_string()))
    }

    /// Provides a storage slot's value for a given account
    fn storage_ref(&self, address: Address, index: U256) -> Result<U256, Self::Error> {
        trace!(?address, index = %format_args!("{:#x}", index), "storage_ref");

        let salt_value =
            self.find(PlainKey::storage_key_bytes(address, index.into()).as_slice())?;

        Ok(salt_value
            .and_then(|v| match PlainValue::decode(v.value()) {
                PlainValue::Storage(value) => Some(value),
                _ => None,
            })
            .unwrap_or_default())
    }

    /// Retrieves historical block hashes according to [EIP-2935](https://eips.ethereum.org/EIPS/eip-2935).
    ///
    /// This method provides block hashes for the EVM BLOCKHASH opcode, supporting up to
    /// the last 8191 blocks. Block hashes are stored in a ring buffer at the designated
    /// EIP-2935 contract address, where the hash for block `N` is stored at storage slot
    /// `N % HISTORY_SERVE_WINDOW`.
    ///
    /// # Arguments
    /// * `number` - The block number to retrieve the hash for
    ///
    /// # Returns
    /// The block hash (B256) for the requested block number
    ///
    /// # Errors
    /// Returns `WitnessDatabaseError` if:
    /// - The block number is outside the EIP-2935 history serve window (> 8191 blocks old)
    /// - The block number is >= current block number (future blocks)
    /// - The witness data is corrupted or storage lookup fails
    fn block_hash_ref(&self, number: u64) -> Result<B256, Self::Error> {
        trace!(number, "block_hash_ref");

        // Return error for blocks beyond EIP-2935 history window
        if number >= self.header.number ||
            number + (HISTORY_SERVE_WINDOW as u64) < self.header.number
        {
            return Err(WitnessDatabaseError(format!(
                "Block {} is outside the history serve window",
                number
            )));
        }

        // Special case: the parent block hash is not included in the witness
        // and must be read from the parent header directly.
        if number == self.header.number - 1 {
            return Ok(self.header.parent_hash);
        }

        // Look up historical block hash in EIP-2935 storage
        self.storage_ref(HISTORY_STORAGE_ADDRESS, U256::from(number % HISTORY_SERVE_WINDOW as u64))
            .map(|res| res.into())
    }
}

/// Witness-backed external environment provider for mega-evm execution.
///
/// Implements the `ExternalEnvs` trait required by mega-evm, providing both
/// `SaltEnv` (for bucket capacity lookups) and `OracleEnv` (for oracle storage)
/// implementations. The environment state is extracted from a SALT witness at
/// construction time for efficient lookups during EVM execution.
#[derive(Debug, Clone)]
pub struct WitnessExternalEnv {
    block_number: BlockNumber,
    bucket_capacities: HashMap<BucketId, u64>,
}

impl WitnessExternalEnv {
    /// Creates a new external environment provider from a SALT witness.
    ///
    /// Extracts bucket capacity metadata from the witness to provide efficient
    /// capacity lookups during EVM execution. Only metadata buckets are scanned
    /// using a range query.
    ///
    /// # Arguments
    ///
    /// * `salt_witness` - The SALT witness containing bucket metadata
    /// * `block_number` - The block number for validation checks
    ///
    /// # Errors
    ///
    /// Fails on a malformed witness: an invalid metadata key, a missing metadata value, or a
    /// value that does not deserialize into a valid `BucketMeta`.
    pub fn new(
        salt_witness: &SaltWitness,
        block_number: BlockNumber,
    ) -> Result<Self, WitnessDatabaseError> {
        Self::from_metadata_entries(salt_witness.kvs.range(METADATA_KEYS_RANGE), block_number)
    }

    /// Shared constructor body: collects bucket capacities from the metadata key range of
    /// a witness's `kvs` map.
    fn from_metadata_entries<'a>(
        entries: impl Iterator<Item = (&'a SaltKey, &'a Option<SaltValue>)>,
        block_number: BlockNumber,
    ) -> Result<Self, WitnessDatabaseError> {
        let bucket_capacities = entries
            .map(|(key, value)| Self::parse_metadata_entry(key, value))
            .collect::<Result<HashMap<_, _>, _>>()?;

        Ok(Self { block_number, bucket_capacities })
    }

    /// Parses a single metadata entry from the witness.
    fn parse_metadata_entry(
        key: &SaltKey,
        value: &Option<SaltValue>,
    ) -> Result<(BucketId, u64), WitnessDatabaseError> {
        let bucket_id = try_bucket_id_from_metadata_key(*key)
            .ok_or_else(|| WitnessDatabaseError(format!("invalid metadata key {key:?}")))?;

        let salt_value = value.as_ref().ok_or_else(|| {
            WitnessDatabaseError(format!("metadata is None for bucket {bucket_id}"))
        })?;

        let meta: BucketMeta = salt_value.try_into().map_err(|e| {
            WitnessDatabaseError(format!("bad metadata for bucket {bucket_id}: {e}"))
        })?;

        Ok((bucket_id, meta.capacity))
    }

    /// [`Self::new`] over a [`LightWitness`]: the same metadata scan, the light witness
    /// only being cheaper to decode.
    pub fn from_light_witness(
        light_witness: &LightWitness,
        block_number: BlockNumber,
    ) -> Result<Self, WitnessDatabaseError> {
        Self::from_metadata_entries(light_witness.kvs.range(METADATA_KEYS_RANGE), block_number)
    }

    /// [`Self::from_light_witness`] directly over a [`LightWitnessExecutor`], without
    /// exposing its wrapped [`LightWitness`].
    pub fn from_light_witness_executor(
        executor: &LightWitnessExecutor,
        block_number: BlockNumber,
    ) -> Result<Self, WitnessDatabaseError> {
        Self::from_metadata_entries(executor.kvs_range(METADATA_KEYS_RANGE), block_number)
    }
}

impl ExternalEnvFactory for WitnessExternalEnv {
    type EnvTypes = (Self, Self);

    fn external_envs(&self, block: BlockNumber) -> ExternalEnvs<Self::EnvTypes> {
        assert_eq!(
            block, self.block_number,
            "block mismatch: expected {}, got {}",
            self.block_number, block
        );
        ExternalEnvs { salt_env: self.clone(), oracle_env: self.clone() }
    }
}

impl SaltEnv for WitnessExternalEnv {
    type Error = WitnessDatabaseError;

    fn get_bucket_capacity(&self, bucket_id: BucketId) -> Result<u64, Self::Error> {
        trace!(?bucket_id, "get_bucket_capacity");

        self.bucket_capacities.get(&bucket_id).copied().ok_or_else(|| {
            WitnessDatabaseError(format!("Capacity of bucket {bucket_id} not in witness"))
        })
    }

    fn bucket_id_for_account(account: Address) -> BucketId {
        hasher::bucket_id(PlainKey::account_key_bytes(&account))
    }

    fn bucket_id_for_slot(address: Address, key: U256) -> BucketId {
        hasher::bucket_id(PlainKey::storage_key_bytes(address, key.into()).as_slice())
    }
}

impl OracleEnv for WitnessExternalEnv {
    fn get_oracle_storage(&self, _slot: U256) -> Option<U256> {
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Verifies successful parsing of valid bucket metadata.
    #[test]
    fn test_parse_metadata_entry_valid() {
        let meta = BucketMeta { nonce: 42, capacity: 1024, used: None };
        let key = SaltKey::from((256u32, 0u64));

        let (bucket_id, capacity) =
            WitnessExternalEnv::parse_metadata_entry(&key, &Some(meta.into())).unwrap();

        assert_eq!(bucket_id, 65536);
        assert_eq!(capacity, 1024);
    }

    #[test]
    fn test_parse_metadata_entry_invalid_key() {
        let value = Some(BucketMeta { nonce: 42, capacity: 1024, used: None }.into());

        for key in [SaltKey::from((0u32, 0u64)), SaltKey::from((256u32, 256u64))] {
            let err = WitnessExternalEnv::parse_metadata_entry(&key, &value).unwrap_err();
            assert_eq!(err.0, format!("invalid metadata key {key:?}"));
        }
    }

    /// Verifies error handling when metadata value is None.
    #[test]
    fn test_parse_metadata_entry_none_value() {
        let key = SaltKey::from((256u32, 0u64));
        let err = WitnessExternalEnv::parse_metadata_entry(&key, &None).unwrap_err();
        assert!(err.0.contains("metadata is None for bucket 65536"));
    }

    /// Verifies error handling when metadata cannot be deserialized.
    #[test]
    fn test_parse_metadata_entry_invalid_metadata() {
        let key = SaltKey::from((256u32, 0u64));
        let invalid_value = SaltValue::new(&[1, 2, 3], &[]);

        let err = WitnessExternalEnv::parse_metadata_entry(&key, &Some(invalid_value)).unwrap_err();

        assert!(err.0.contains("bad metadata for bucket 65536"));
    }

    /// `code_by_hash_ref` serves bytecode from the pre-populated contracts map: the empty-code
    /// hash short-circuits to empty bytecode, a present hash returns the bytecode (a cheap clone
    /// sharing the same underlying buffer), and an absent hash errors. revm normally reads code
    /// inline via `basic_ref`'s `AccountInfo.code`, so this by-hash path is otherwise untested.
    #[test]
    fn code_by_hash_ref_serves_contracts_map() {
        let header = Header::default();
        let witness = LightWitness { kvs: Default::default(), levels: Default::default() };

        let code = Bytecode::new_raw(Bytes::from_static(&[0x60, 0x00, 0x60, 0x01]));
        let hash = code.hash_slow();
        let mut contracts = HashMap::default();
        contracts.insert(hash, code.clone());

        let db = WitnessDatabase { header: &header, witness: &witness, contracts: &contracts };

        // Empty-code hash short-circuits to empty bytecode without touching the map.
        assert!(db.code_by_hash_ref(KECCAK_EMPTY).unwrap().is_empty());

        let got = db.code_by_hash_ref(hash).unwrap();
        // Correctness: the bytecode for the requested hash came back.
        assert_eq!(got.bytes_slice(), code.bytes_slice());
        // Cheap-clone property: the returned value shares the same underlying allocation.
        assert_eq!(got.bytes_slice().as_ptr(), code.bytes_slice().as_ptr());

        // Absent hash errors.
        let err = db.code_by_hash_ref(B256::from([0xAB; 32])).unwrap_err();
        assert!(err.0.contains("Code not found"));
    }
}
