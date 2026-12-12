//! EVM data types and encoding utilities for SALT plain keys and values.
use std::{collections::BTreeMap, vec::Vec};

pub use alloy_primitives::Bytes;
use alloy_primitives::{Address, B256, FixedBytes, U256};
use revm::primitives::KECCAK_EMPTY;
use salt::{SaltKey, SaltValue};
const SLOT_KEY_LEN: usize = 32;
const ACCOUNT_ADDRESS_LEN: usize = 20;
const STORAGE_SLOT_KEY_LEN: usize = 52;
const EOA_ACCOUNT_LEN: usize = 40;
const CONTRACT_ACCOUNT_LEN: usize = 72;
const STORAGE_VALUE_LEN: usize = 32;
#[derive(Hash, Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum PlainKey {
    Account(Address),
    Storage(Address, B256),
    Unknown(Vec<u8>),
}
impl PlainKey {
    pub fn encode(&self) -> Vec<u8> {
        match self {
            Self::Account(a) => a.as_slice().to_vec(),
            Self::Storage(a, s) => Self::storage_key_bytes(*a, *s).to_vec(),
            Self::Unknown(d) => d.clone(),
        }
    }
    #[inline]
    pub(crate) fn account_key_bytes(address: &Address) -> &[u8] {
        address.as_slice()
    }
    #[inline]
    pub(crate) fn storage_key_bytes(address: Address, slot: B256) -> FixedBytes<52> {
        address.concat_const::<SLOT_KEY_LEN, STORAGE_SLOT_KEY_LEN>(slot)
    }
    pub fn decode(buf: &[u8]) -> Self {
        match buf.len() {
            ACCOUNT_ADDRESS_LEN => Self::Account(Address::from_slice(buf)),
            STORAGE_SLOT_KEY_LEN => {
                Self::Storage(Address::from_slice(&buf[..20]), B256::from_slice(&buf[20..]))
            }
            _ => Self::Unknown(buf.to_vec()),
        }
    }
}
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum PlainValue {
    Account(Account),
    Storage(U256),
    Unknown(Vec<u8>),
}
impl PlainValue {
    #[inline]
    pub(crate) fn encode_account_into<'a>(acc: &Account, buf: &'a mut [u8; 72]) -> &'a [u8] {
        buf[..8].copy_from_slice(&acc.nonce.to_be_bytes());
        buf[8..40].copy_from_slice(&acc.balance.to_be_bytes::<32>());
        if let Some(ch) = acc.codehash {
            buf[40..72].copy_from_slice(ch.as_slice());
            &buf[..]
        } else {
            &buf[..40]
        }
    }
    pub fn encode(&self) -> Vec<u8> {
        match self {
            Self::Account(a) => Self::encode_account_into(a, &mut [0u8; 72]).to_vec(),
            Self::Storage(v) => v.to_be_bytes::<32>().to_vec(),
            Self::Unknown(d) => d.clone(),
        }
    }
    pub fn decode(buf: &[u8]) -> Self {
        let acct = |ch| {
            Self::Account(Account {
                nonce: u64::from_be_bytes(buf[..8].try_into().unwrap()),
                balance: U256::from_be_slice(&buf[8..40]),
                codehash: ch,
            })
        };
        match buf.len() {
            EOA_ACCOUNT_LEN => acct(None),
            CONTRACT_ACCOUNT_LEN => acct(Some(B256::from_slice(&buf[40..]))),
            STORAGE_VALUE_LEN => Self::Storage(U256::from_be_slice(buf)),
            _ => Self::Unknown(buf.to_vec()),
        }
    }
}
#[derive(Clone, Copy, Debug, PartialEq, Eq, Default)]
pub struct Account {
    pub nonce: u64,
    pub balance: U256,
    pub codehash: Option<B256>,
}
impl Account {
    #[inline]
    pub fn is_empty(&self) -> bool {
        self.balance.is_zero() && self.nonce == 0 && self.codehash.is_none()
    }
}
#[inline]
pub(crate) fn code_hash_of(v: &SaltValue) -> Option<B256> {
    (v.key().len() == 20 && v.value().len() == 72)
        .then(|| B256::from_slice(&v.value()[40..72]))
        .filter(|&ch| ch != KECCAK_EMPTY)
}
pub fn iter_code_hashes(
    kvs: &BTreeMap<SaltKey, Option<SaltValue>>,
) -> impl Iterator<Item = B256> + '_ {
    kvs.values().flatten().filter_map(code_hash_of)
}
pub fn collect_code_hashes(kvs: &BTreeMap<SaltKey, Option<SaltValue>>) -> Vec<B256> {
    let mut h: Vec<B256> = iter_code_hashes(kvs).collect();
    h.sort_unstable();
    h.dedup();
    h
}

#[cfg(test)]
mod tests {
    use std::vec;

    use super::*;
    fn account_kv(addr: u8, codehash: Option<B256>) -> SaltValue {
        let k = PlainKey::Account(Address::from([addr; 20])).encode();
        let v = PlainValue::Account(Account { nonce: 1, balance: U256::ZERO, codehash }).encode();
        SaltValue::new(&k, &v)
    }
    fn storage_kv(addr: u8, slot: u8, value: u64) -> SaltValue {
        let k = PlainKey::Storage(Address::from([addr; 20]), B256::from([slot; 32])).encode();
        let v = PlainValue::Storage(U256::from(value)).encode();
        SaltValue::new(&k, &v)
    }
    fn kvs(entries: Vec<Option<SaltValue>>) -> BTreeMap<SaltKey, Option<SaltValue>> {
        entries.into_iter().enumerate().map(|(i, v)| (SaltKey::from((0u32, i as u64)), v)).collect()
    }
    #[test]
    fn stack_key_encodings_and_roundtrips() {
        let addr = Address::from([0x11; 20]);
        let slot = B256::from([0xAB; 32]);
        assert_eq!(PlainKey::account_key_bytes(&addr), [0x11u8; 20]);
        assert_eq!(PlainKey::Account(addr).encode(), [0x11u8; 20]);
        let mut expected_storage = [0xABu8; 52];
        expected_storage[..20].fill(0x11);
        assert_eq!(PlainKey::storage_key_bytes(addr, slot).as_slice(), expected_storage);
        assert_eq!(PlainKey::Storage(addr, slot).encode(), expected_storage);
        for (key, len) in [
            (PlainKey::Account(addr), 20),
            (PlainKey::Account(Address::ZERO), 20),
            (PlainKey::Storage(addr, slot), 52),
        ] {
            let encoded = key.encode();
            assert_eq!(encoded.len(), len);
            assert_eq!(PlainKey::decode(&encoded), key);
        }
        let unk = PlainKey::decode(&[0u8; 10]);
        assert!(matches!(unk, PlainKey::Unknown(_)));
        assert_eq!(unk.encode(), vec![0u8; 10]);
    }
    #[test]
    fn plain_value_and_account_checks() {
        let ch = Some(B256::from([0xCC; 32]));
        let acct = |n, b, c| PlainValue::Account(Account { nonce: n, balance: b, codehash: c });
        for (value, len) in [
            (acct(42, U256::from(1_000_000u64), None), 40),
            (acct(0, U256::MAX, None), 40),
            (acct(u64::MAX, U256::ZERO, None), 40),
            (acct(1, U256::from(500u64), ch), 72),
            (PlainValue::Storage(U256::from(0xDEADBEEFu64)), 32),
            (PlainValue::Storage(U256::MAX), 32),
            (PlainValue::Storage(U256::ZERO), 32),
        ] {
            let encoded = value.encode();
            assert_eq!(encoded.len(), len);
            assert_eq!(PlainValue::decode(&encoded), value);
        }
        let unk = PlainValue::decode(&[0u8; 15]);
        assert!(matches!(unk, PlainValue::Unknown(_)));
        assert_eq!(unk.encode(), vec![0u8; 15]);
        assert!(Account::default().is_empty());
        assert!(!Account { nonce: 1, ..Account::default() }.is_empty());
        assert!(!Account { balance: U256::from(1u64), ..Account::default() }.is_empty());
        assert!(!Account { codehash: Some(B256::ZERO), ..Account::default() }.is_empty());
    }
    #[test]
    fn code_hashes_filtering_and_dedup() {
        let (hi, lo) = (B256::from([0xEE; 32]), B256::from([0x11; 32]));
        let map = kvs(vec![
            Some(account_kv(1, Some(hi))),
            Some(account_kv(2, None)),
            Some(account_kv(3, Some(KECCAK_EMPTY))),
            Some(storage_kv(4, 5, 42)),
            None,
            Some(account_kv(6, Some(lo))),
            Some(account_kv(7, Some(hi))),
        ]);
        assert_eq!(iter_code_hashes(&map).collect::<Vec<_>>(), vec![hi, lo, hi]);
        assert_eq!(collect_code_hashes(&map), vec![lo, hi]);
        assert_eq!(iter_code_hashes(&BTreeMap::new()).count(), 0);
    }
}
