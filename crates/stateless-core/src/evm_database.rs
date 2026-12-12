//! Witness-backed `revm::DatabaseRef` and mega-evm external environment.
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
    bucket_id_from_metadata_key, hasher, traits::StateReader,
};
use tracing::trace;

use crate::{
    data_types::{PlainKey, PlainValue},
    light_witness::{LightWitness, LightWitnessExecutor},
};
#[derive(Debug, Clone, thiserror::Error)]
#[error("{0}")]
pub struct WitnessDatabaseError(pub String);
impl DBErrorMarker for WitnessDatabaseError {}
#[derive(Debug)]
pub struct WitnessDatabase<'a, W> {
    pub header: &'a Header,
    pub witness: &'a W,
    pub contracts: &'a HashMap<B256, Bytecode>,
}
impl<W: StateReader> WitnessDatabase<'_, W>
where
    W::Error: core::fmt::Display,
{
    #[inline]
    fn find(&self, plain_key: &[u8]) -> Result<Option<SaltValue>, WitnessDatabaseError> {
        if let Ok(sk) = self.witness.plain_value_fast(plain_key) {
            return self.witness.value(sk).map_err(|e| WitnessDatabaseError(e.to_string()));
        }
        EphemeralSaltState::new(self.witness)
            .find(plain_key)
            .map(|found| found.map(|(_, v)| v))
            .map_err(|e| WitnessDatabaseError(e.to_string()))
    }
}
impl<W: StateReader> DatabaseRef for WitnessDatabase<'_, W>
where
    W::Error: core::fmt::Display,
{
    type Error = WitnessDatabaseError;
    fn basic_ref(&self, address: Address) -> Result<Option<AccountInfo>, Self::Error> {
        trace!(?address, "basic_ref");
        let sv = self.find(PlainKey::account_key_bytes(&address))?;
        Ok(sv.and_then(|v| match PlainValue::decode(v.value()) {
            PlainValue::Account(acc) => Some(AccountInfo {
                balance: acc.balance,
                nonce: acc.nonce,
                code_hash: acc.codehash.unwrap_or(KECCAK_EMPTY),
                code: acc.codehash.and_then(|h| self.contracts.get(&h)).cloned(),
                account_id: None,
            }),
            _ => None,
        }))
    }
    fn code_by_hash_ref(&self, code_hash: B256) -> Result<Bytecode, Self::Error> {
        trace!(?code_hash, "code_by_hash_ref");
        if code_hash == KECCAK_EMPTY {
            return Ok(Bytecode::new_raw(Bytes::new()));
        }
        self.contracts
            .get(&code_hash)
            .cloned()
            .ok_or_else(|| WitnessDatabaseError("Code not found".into()))
    }
    fn storage_ref(&self, address: Address, index: U256) -> Result<U256, Self::Error> {
        trace!(?address, index = %format_args!("{:#x}", index), "storage_ref");
        Ok(self
            .find(PlainKey::storage_key_bytes(address, index.into()).as_slice())?
            .and_then(|v| match PlainValue::decode(v.value()) {
                PlainValue::Storage(val) => Some(val),
                _ => None,
            })
            .unwrap_or_default())
    }
    fn block_hash_ref(&self, number: u64) -> Result<B256, Self::Error> {
        trace!(number, "block_hash_ref");
        if number >= self.header.number ||
            number + (HISTORY_SERVE_WINDOW as u64) < self.header.number
        {
            return Err(WitnessDatabaseError(format!(
                "Block {number} is outside the history serve window"
            )));
        }
        if number == self.header.number - 1 {
            return Ok(self.header.parent_hash);
        }
        self.storage_ref(HISTORY_STORAGE_ADDRESS, U256::from(number % HISTORY_SERVE_WINDOW as u64))
            .map(Into::into)
    }
}
#[derive(Debug, Clone)]
pub struct WitnessExternalEnv {
    block_number: BlockNumber,
    bucket_capacities: HashMap<BucketId, u64>,
}
impl WitnessExternalEnv {
    pub fn new(sw: &SaltWitness, block_number: BlockNumber) -> Result<Self, WitnessDatabaseError> {
        Self::from_metadata_entries(sw.kvs.range(METADATA_KEYS_RANGE), block_number)
    }
    pub fn from_light_witness(
        lw: &LightWitness,
        block_number: BlockNumber,
    ) -> Result<Self, WitnessDatabaseError> {
        Self::from_metadata_entries(lw.kvs.range(METADATA_KEYS_RANGE), block_number)
    }
    pub fn from_light_witness_executor(
        ex: &LightWitnessExecutor,
        block_number: BlockNumber,
    ) -> Result<Self, WitnessDatabaseError> {
        Self::from_metadata_entries(ex.meta_kvs(), block_number)
    }
    fn from_metadata_entries<'a>(
        entries: impl Iterator<Item = (&'a SaltKey, &'a Option<SaltValue>)>,
        block_number: BlockNumber,
    ) -> Result<Self, WitnessDatabaseError> {
        let bucket_capacities = entries
            .map(|(k, v)| Self::parse_metadata_entry(k, v))
            .collect::<Result<HashMap<_, _>, _>>()?;
        Ok(Self { block_number, bucket_capacities })
    }
    fn parse_metadata_entry(
        key: &SaltKey,
        value: &Option<SaltValue>,
    ) -> Result<(BucketId, u64), WitnessDatabaseError> {
        let id = bucket_id_from_metadata_key(*key);
        let sv = value
            .as_ref()
            .ok_or_else(|| WitnessDatabaseError(format!("metadata is None for bucket {id}")))?;
        let meta: BucketMeta = sv
            .try_into()
            .map_err(|e| WitnessDatabaseError(format!("bad metadata for bucket {id}: {e}")))?;
        Ok((id, meta.capacity))
    }
}
impl ExternalEnvFactory for WitnessExternalEnv {
    type EnvTypes = (Self, Self);
    fn external_envs(&self, block: BlockNumber) -> ExternalEnvs<Self::EnvTypes> {
        assert_eq!(
            block, self.block_number,
            "block mismatch: expected {}, got {block}",
            self.block_number
        );
        ExternalEnvs { salt_env: self.clone(), oracle_env: self.clone() }
    }
}
impl SaltEnv for WitnessExternalEnv {
    type Error = WitnessDatabaseError;
    fn get_bucket_capacity(&self, id: BucketId) -> Result<u64, Self::Error> {
        trace!(bucket_id = ?id, "get_bucket_capacity");
        self.bucket_capacities
            .get(&id)
            .copied()
            .ok_or_else(|| WitnessDatabaseError(format!("Capacity of bucket {id} not in witness")))
    }
    fn bucket_id_for_account(account: Address) -> BucketId {
        hasher::bucket_id(PlainKey::account_key_bytes(&account))
    }
    fn bucket_id_for_slot(address: Address, key: U256) -> BucketId {
        hasher::bucket_id(PlainKey::storage_key_bytes(address, key.into()).as_slice())
    }
}
impl OracleEnv for WitnessExternalEnv {
    fn get_oracle_storage(&self, _: U256) -> Option<U256> {
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn parse_metadata_entries() {
        let key = SaltKey::from((256u32, 0u64));
        let meta = BucketMeta { nonce: 42, capacity: 1024, used: None };
        assert_eq!(
            WitnessExternalEnv::parse_metadata_entry(&key, &Some(meta.into())).unwrap(),
            (65536, 1024)
        );
        assert!(
            WitnessExternalEnv::parse_metadata_entry(&key, &None)
                .unwrap_err()
                .0
                .contains("metadata is None for bucket 65536")
        );
        assert!(
            WitnessExternalEnv::parse_metadata_entry(&key, &Some(SaltValue::new(&[1, 2, 3], &[])))
                .unwrap_err()
                .0
                .contains("bad metadata for bucket 65536")
        );
    }
    #[test]
    fn code_by_hash_ref_serves_contracts_map() {
        let (header, witness, code) = (
            Header::default(),
            LightWitness::default(),
            Bytecode::new_raw(Bytes::from_static(&[0x60, 0x00, 0x60, 0x01])),
        );
        let hash = code.hash_slow();
        let mut contracts = HashMap::default();
        contracts.insert(hash, code.clone());
        let db = WitnessDatabase { header: &header, witness: &witness, contracts: &contracts };
        assert!(db.code_by_hash_ref(KECCAK_EMPTY).unwrap().is_empty());
        let got = db.code_by_hash_ref(hash).unwrap();
        assert_eq!(
            (got.bytes_slice(), got.bytes_slice().as_ptr()),
            (code.bytes_slice(), code.bytes_slice().as_ptr())
        );
        assert!(
            db.code_by_hash_ref(B256::from([0xAB; 32])).unwrap_err().0.contains("Code not found")
        );
    }
}
