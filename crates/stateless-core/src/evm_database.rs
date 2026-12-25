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
use alloy_primitives::{Address, B256, map::HashMap};
use mega_evm::{EmptyExternalEnv, ExternalEnvs, SaltEnv};
use revm::{
    DatabaseRef,
    database::DBErrorMarker,
    primitives::{Bytes, KECCAK_EMPTY, U256},
    state::{AccountInfo, Bytecode},
};
use salt::{
    BucketId, BucketMeta, EphemeralSaltState, METADATA_KEYS_RANGE, SaltKey, SaltValue, SaltWitness,
    constant::MIN_BUCKET_SIZE, hasher, traits::StateReader, try_bucket_id_from_metadata_key,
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
///
/// # Security
///
/// `WitnessDatabase` reads state directly from `witness` without verifying cryptographic proofs.
/// Callers executing against untrusted witnesses MUST verify them first via
/// [`crate::executor::VerifiedWitness::verify`] (or source the witness from trusted storage).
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

    /// Provides basic account information from the witness.
    ///
    /// Rejects non-`Account` values (e.g. re-sliced `kv_hash` payloads) instead of silently
    /// treating the account as absent.
    fn basic_ref(&self, address: Address) -> Result<Option<AccountInfo>, Self::Error> {
        trace!(?address, "basic_ref");

        let Some(v) = self.find(PlainKey::account_key_bytes(&address))? else {
            return Ok(None);
        };
        let PlainValue::Account(acc) = PlainValue::decode(v.value()) else {
            return Err(WitnessDatabaseError(format!(
                "invalid account value for {address}: unexpected length {} bytes",
                v.value().len()
            )));
        };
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

    /// Provides a storage slot's value for a given account.
    ///
    /// Rejects non-`Storage` values (e.g. re-sliced `kv_hash` payloads) instead of silently
    /// returning zero.
    fn storage_ref(&self, address: Address, index: U256) -> Result<U256, Self::Error> {
        trace!(?address, index = %format_args!("{:#x}", index), "storage_ref");

        let Some(v) = self.find(PlainKey::storage_key_bytes(address, index.into()).as_slice())?
        else {
            return Ok(U256::ZERO);
        };
        let PlainValue::Storage(value) = PlainValue::decode(v.value()) else {
            return Err(WitnessDatabaseError(format!(
                "invalid storage value for {address} slot {index:#x}: unexpected length {} bytes",
                v.value().len()
            )));
        };
        Ok(value)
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

/// External environment type tuple for witness-backed execution: SALT bucket capacities from the
/// witness paired with an empty oracle environment.
pub type WitnessExtEnvs = (WitnessExternalEnv, EmptyExternalEnv);

/// Witness-backed SALT external environment provider for mega-evm execution.
///
/// Implements [`SaltEnv`] (for bucket capacity lookups) from the metadata entries extracted from a
/// SALT witness at construction time, and converts directly into [`ExternalEnvs<WitnessExtEnvs>`]
/// via [`Self::into_external_envs`] without cloning its capacity table.
#[derive(Debug, Clone)]
pub struct WitnessExternalEnv {
    bucket_capacities: HashMap<BucketId, u64>,
}

impl WitnessExternalEnv {
    /// Creates a new external environment provider from a SALT witness.
    ///
    /// Extracts bucket capacity metadata from the witness to provide efficient
    /// capacity lookups during EVM execution. Only metadata buckets are scanned
    /// using a range query.
    ///
    /// # Errors
    ///
    /// Fails on a malformed witness: a metadata key with no value, or a metadata value that
    /// does not deserialize into a valid `BucketMeta`.
    ///
    /// # Security
    ///
    /// Performs structural metadata validation only — it does **not** verify cryptographic proofs.
    /// Callers consuming untrusted witnesses MUST verify them first via
    /// [`crate::executor::VerifiedWitness::verify`] (or source the witness from trusted storage).
    pub fn new(salt_witness: &SaltWitness) -> Result<Self, WitnessDatabaseError> {
        Self::from_metadata_entries(salt_witness.kvs.range(METADATA_KEYS_RANGE))
    }

    /// Shared constructor body: collects bucket capacities from the metadata key range of
    /// a witness's `kvs` map, rejecting duplicate `BucketId` entries.
    fn from_metadata_entries<'a>(
        entries: impl Iterator<Item = (&'a SaltKey, &'a Option<SaltValue>)>,
    ) -> Result<Self, WitnessDatabaseError> {
        let mut bucket_capacities = HashMap::default();
        for (key, value) in entries {
            let (bucket_id, capacity) = Self::parse_metadata_entry(key, value)?;
            if bucket_capacities.insert(bucket_id, capacity).is_some() {
                return Err(WitnessDatabaseError(format!(
                    "duplicate metadata entry for bucket {bucket_id}"
                )));
            }
        }

        Ok(Self { bucket_capacities })
    }

    /// Parses and validates a single metadata entry from the witness.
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

        if meta.capacity < MIN_BUCKET_SIZE as u64 {
            return Err(WitnessDatabaseError(format!(
                "capacity {} below MIN_BUCKET_SIZE for bucket {bucket_id}",
                meta.capacity
            )));
        }

        Ok((bucket_id, meta.capacity))
    }

    /// [`Self::new`] over a [`LightWitness`]: the same metadata scan, the light witness
    /// only being cheaper to decode.
    pub fn from_light_witness(light_witness: &LightWitness) -> Result<Self, WitnessDatabaseError> {
        Self::from_metadata_entries(light_witness.kvs.range(METADATA_KEYS_RANGE))
    }

    /// [`Self::from_light_witness`] directly over a [`LightWitnessExecutor`], without
    /// exposing its wrapped [`LightWitness`].
    pub fn from_light_witness_executor(
        executor: &LightWitnessExecutor,
    ) -> Result<Self, WitnessDatabaseError> {
        Self::from_metadata_entries(executor.kvs_range(METADATA_KEYS_RANGE))
    }

    /// Wraps this witness SALT environment with [`EmptyExternalEnv`] for `mega-executor` entry
    /// points, moving the bucket-capacity map without cloning it.
    pub fn into_external_envs(self) -> ExternalEnvs<WitnessExtEnvs> {
        ExternalEnvs { salt_env: self, oracle_env: EmptyExternalEnv }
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

    fn executor_with_single_entry(plain_key: &[u8], plain_val: &[u8]) -> LightWitnessExecutor {
        let bucket_id = hasher::bucket_id(plain_key);
        let kvs = std::collections::BTreeMap::from([
            (salt::bucket_metadata_key(bucket_id), Some(BucketMeta::default().into())),
            (SaltKey::from((bucket_id, 0u64)), Some(SaltValue::new(plain_key, plain_val))),
        ]);
        LightWitnessExecutor::from(LightWitness { kvs, levels: Default::default() })
    }

    /// `basic_ref` and `storage_ref` must error on re-sliced `kv_hash` payloads (`Unknown`) and
    /// mismatched `Account`/`Storage` variants rather than silently returning `None` or `0`.
    #[test]
    fn db_reads_reject_resliced_and_mismatched_values() {
        let header = Header::default();
        let contracts = HashMap::default();
        let addr = Address::from([0x11; 20]);
        let slot = U256::from(0x22u64);

        // Storage `[52B key, 32B val]` re-sliced as `[20B addr, 64B unknown]` -> basic_ref errors.
        let mut s_combined = PlainKey::Storage(addr, slot.into()).encode();
        s_combined.extend_from_slice(&PlainValue::Storage(U256::from(0xCAFEu64)).encode());
        let (k, v) = s_combined.split_at(20);
        let ex = executor_with_single_entry(k, v);
        let db = WitnessDatabase { header: &header, witness: &ex, contracts: &contracts };
        assert!(db.basic_ref(addr).unwrap_err().0.contains("unexpected length 64"));

        // 32B Storage value under an account key -> basic_ref errors.
        let ex = executor_with_single_entry(addr.as_slice(), &PlainValue::Storage(slot).encode());
        let db = WitnessDatabase { header: &header, witness: &ex, contracts: &contracts };
        assert!(db.basic_ref(addr).unwrap_err().0.contains("unexpected length 32"));

        // Unknown value under a storage key -> storage_ref errors.
        let storage_key = PlainKey::Storage(addr, slot.into()).encode();
        let ex = executor_with_single_entry(&storage_key, &[0x99; 15]);
        let db = WitnessDatabase { header: &header, witness: &ex, contracts: &contracts };
        assert!(db.storage_ref(addr, slot).unwrap_err().0.contains("unexpected length 15"));

        // Contract `[20B addr, 72B val]` re-sliced as `[52B storage_key, 40B eoa]` -> storage_ref
        // errors.
        let mut c_combined = addr.to_vec();
        c_combined.extend_from_slice(
            &PlainValue::Account(crate::data_types::Account {
                nonce: 5,
                balance: U256::from(1234u64),
                codehash: Some(B256::from([0xCC; 32])),
            })
            .encode(),
        );
        let (rk, rv) = c_combined.split_at(52);
        let resliced_slot = U256::from_be_slice(&rk[20..52]);
        let ex = executor_with_single_entry(rk, rv);
        let db = WitnessDatabase { header: &header, witness: &ex, contracts: &contracts };
        assert!(
            db.storage_ref(addr, resliced_slot).unwrap_err().0.contains("unexpected length 40")
        );
    }

    /// `WitnessExternalEnv` rejects out-of-range metadata slots (incl. `u32` truncation aliases),
    /// data-bucket keys, duplicate `BucketId`s, `None` tombstones, trailing value bytes, and
    /// capacities outside `[MIN_BUCKET_SIZE, MAX_BUCKET_SIZE]`.
    #[test]
    fn external_env_validates_metadata_entries() {
        let valid_meta = SaltValue::from(BucketMeta::default());
        let key = SaltKey::from((256u32, 0u64));

        // Out-of-range metadata slots and non-metadata buckets fail cleanly (no truncation/panic).
        for bad_key in [
            SaltKey::from((256u32, salt::constant::META_BUCKET_SIZE as u64)),
            SaltKey::from((256u32, (1u64 << 32) | 5)),
            SaltKey::from((salt::constant::NUM_META_BUCKETS as u32, 0u64)),
        ] {
            let err = WitnessExternalEnv::parse_metadata_entry(&bad_key, &Some(valid_meta.clone()))
                .unwrap_err();
            assert!(err.0.contains("invalid metadata key"), "{bad_key:?}: {err}");
        }
        let aliased = LightWitness {
            kvs: std::collections::BTreeMap::from([
                (key, Some(valid_meta.clone())),
                (SaltKey::from((256u32, (1u64 << 32) | 5)), Some(valid_meta.clone())),
            ]),
            levels: Default::default(),
        };
        assert!(
            WitnessExternalEnv::from_light_witness(&aliased)
                .unwrap_err()
                .0
                .contains("invalid metadata key")
        );

        // Duplicate target BucketId is rejected.
        let v1 = Some(valid_meta.clone());
        let v2 = Some(SaltValue::from(BucketMeta { nonce: 0, capacity: 4096, used: None }));
        let err = WitnessExternalEnv::from_metadata_entries([(&key, &v1), (&key, &v2)].into_iter())
            .unwrap_err();
        assert!(err.0.contains("duplicate metadata entry for bucket 65536"));

        // `None` tombstone via `from_light_witness` fails without panicking.
        let light = LightWitness {
            kvs: std::collections::BTreeMap::from([(SaltKey::from((256u32, 7u64)), None)]),
            levels: Default::default(),
        };
        assert!(WitnessExternalEnv::from_light_witness(&light).unwrap_err().0.contains("None"));

        // Trailing value bytes are rejected.
        let trailing = SaltValue::new(&BucketMeta::default().to_bytes(), &[0x01]);
        assert!(
            WitnessExternalEnv::parse_metadata_entry(&key, &Some(trailing))
                .unwrap_err()
                .0
                .contains("bad metadata")
        );

        // Capacities outside `[MIN_BUCKET_SIZE, MAX_BUCKET_SIZE]` are rejected; valid ones succeed.
        for cap in [0u64, salt::constant::MAX_BUCKET_SIZE + 1, u64::MAX] {
            let raw = BucketMeta { nonce: 0, capacity: cap, used: None }.to_bytes();
            let err =
                WitnessExternalEnv::parse_metadata_entry(&key, &Some(SaltValue::new(&raw, &[])))
                    .unwrap_err();
            assert!(err.0.contains("bad metadata"), "cap {cap}: {err}");
        }
        for cap in [1u64, MIN_BUCKET_SIZE as u64 - 1] {
            let meta = BucketMeta { nonce: 0, capacity: cap, used: None };
            let err =
                WitnessExternalEnv::parse_metadata_entry(&key, &Some(meta.into())).unwrap_err();
            assert!(err.0.contains("below MIN_BUCKET_SIZE"), "cap {cap}: {err}");
        }
        for cap in
            [MIN_BUCKET_SIZE as u64, MIN_BUCKET_SIZE as u64 * 3, salt::constant::MAX_BUCKET_SIZE]
        {
            let meta = BucketMeta { nonce: 0, capacity: cap, used: None };
            assert_eq!(
                WitnessExternalEnv::parse_metadata_entry(&key, &Some(meta.into())).unwrap(),
                (65536, cap)
            );
        }

        // `from_light_witness_executor` exposes the same metadata capacities as
        // `from_light_witness`.
        let valid_light = LightWitness {
            kvs: std::collections::BTreeMap::from([(key, Some(valid_meta))]),
            levels: Default::default(),
        };
        let env = WitnessExternalEnv::from_light_witness_executor(&LightWitnessExecutor::from(
            valid_light,
        ))
        .unwrap();
        assert_eq!(env.get_bucket_capacity(65536).unwrap(), MIN_BUCKET_SIZE as u64);
    }
}
