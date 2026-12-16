//! EVM data types and encoding utilities.
//!
//! This module defines the core data types used throughout the EVM validation process,
//! including account structures, storage keys, and their binary encoding formats.
//! These types provide a stable interface for representing Ethereum state data
//! without depending on external EVM libraries.
//!
//! # Types
//!
//! The module defines:
//! - [`PlainKey`]: An account address or storage slot
//! - [`PlainValue`]: Account or storage data
//! - [`Account`]: An EVM account containing nonce, balance, and optional bytecode hash
//!
//! # Encoding Format
//!
//! ## Keys
//! - Account keys: 20 bytes (address)
//! - Storage keys: 52 bytes (20-byte address + 32-byte storage slot)
//!
//! ## Values
//! - EOA accounts: 40 bytes (8-byte nonce + 32-byte balance)
//! - Contract accounts: 72 bytes (8-byte nonce + 32-byte balance + 32-byte bytecode hash)
//! - Storage values: 32 bytes (U256 value)

use std::{collections::BTreeMap, vec::Vec};

pub use alloy_primitives::Bytes;
use alloy_primitives::{Address, B256, FixedBytes, U256};
use revm::primitives::KECCAK_EMPTY;
use salt::{SaltKey, SaltValue};

/// Length of a storage slot key in bytes (32)
const SLOT_KEY_LEN: usize = B256::len_bytes();
/// Length of an account address in bytes (20)
const ACCOUNT_ADDRESS_LEN: usize = Address::len_bytes();
/// Total length of a storage key in bytes (20 + 32 = 52)
const STORAGE_SLOT_KEY_LEN: usize = ACCOUNT_ADDRESS_LEN + SLOT_KEY_LEN;

/// Length of an EOA account value in bytes (8-byte nonce + 32-byte balance)
const EOA_ACCOUNT_LEN: usize = 8 + 32;
/// Length of a contract account value in bytes (EOA + 32-byte bytecode hash)
const CONTRACT_ACCOUNT_LEN: usize = EOA_ACCOUNT_LEN + 32;
/// Length of a storage value in bytes (U256)
const STORAGE_VALUE_LEN: usize = 32;

/// Represents a key in the EVM world state for testing.
///
/// This enum distinguishes between account keys (just an address) and
/// storage slot keys (address + slot identifier).
#[derive(Hash, Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum PlainKey {
    /// Key for an account state (20-byte address)
    Account(Address),
    /// Key for a storage slot: (address, storage slot)
    Storage(Address, B256),
    /// Unknown key format (for malformed data), preserving raw bytes
    Unknown(Vec<u8>),
}

impl PlainKey {
    /// Encodes the key into a byte vector — the owned form, for callers that must *keep* the
    /// key (a map key, a stored key). A lookup that only borrows the bytes for the duration of
    /// the call should use [`Self::account_key_bytes`] / [`Self::storage_key_bytes`], which
    /// this delegates to; the choice is about ownership, not about how hot the path is.
    ///
    /// # Returns
    /// - Account: 20-byte address
    /// - Storage: 52-byte concatenation of address (20) + slot (32)
    /// - Unknown: preserved raw bytes from decode
    pub fn encode(&self) -> Vec<u8> {
        match self {
            PlainKey::Account(addr) => Self::account_key_bytes(addr).to_vec(),
            PlainKey::Storage(addr, slot) => Self::storage_key_bytes(*addr, *slot).to_vec(),
            PlainKey::Unknown(data) => data.clone(),
        }
    }

    /// Encoding of an account key — the raw address bytes.
    ///
    /// The primary definition of this encoding; [`Self::encode`] is the owned form derived
    /// from it, so the two cannot disagree about what key a lookup targets.
    #[inline]
    pub(crate) fn account_key_bytes(address: &Address) -> &[u8] {
        address.as_slice()
    }

    /// Stack-allocated encoding of a storage-slot key — address (20) ++ slot (32).
    ///
    /// The primary definition of this encoding; [`Self::encode`] is the owned form derived
    /// from it, so the two cannot disagree about what key a lookup targets.
    #[inline]
    pub(crate) fn storage_key_bytes(
        address: Address,
        slot: B256,
    ) -> FixedBytes<STORAGE_SLOT_KEY_LEN> {
        address.concat_const::<SLOT_KEY_LEN, STORAGE_SLOT_KEY_LEN>(slot)
    }

    /// Decodes a byte slice into a PlainKey.
    ///
    /// Returns `PlainKey::Unknown` if the buffer length is neither 20 (account)
    /// nor 52 (storage) bytes.
    pub fn decode(buf: &[u8]) -> Self {
        match buf.len() {
            ACCOUNT_ADDRESS_LEN => PlainKey::Account(Address::from_slice(buf)),
            STORAGE_SLOT_KEY_LEN => {
                let addr = Address::from_slice(&buf[..ACCOUNT_ADDRESS_LEN]);
                let slot_id = B256::from_slice(&buf[ACCOUNT_ADDRESS_LEN..]);
                PlainKey::Storage(addr, slot_id)
            }
            _ => PlainKey::Unknown(buf.to_vec()),
        }
    }
}

/// Represents a value in the EVM world state for testing.
///
/// This enum encodes either account data or storage slot values in a
/// compact binary format.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum PlainValue {
    /// Account data containing nonce, balance, and optional bytecode hash.
    /// An empty account (zero nonce and balance) typically indicates deletion.
    Account(Account),
    /// Storage slot value (256-bit unsigned integer)
    Storage(U256),
    /// Unknown value format (for malformed data), preserving raw bytes
    Unknown(Vec<u8>),
}

impl PlainValue {
    /// Encodes the value into a byte vector.
    ///
    /// # Returns
    /// - EOA Account: 40 bytes (8-byte nonce + 32-byte balance)
    /// - Contract Account: 72 bytes (8-byte nonce + 32-byte balance + 32-byte bytecode hash)
    /// - Storage: 32 bytes (U256 value)
    /// - Unknown: preserved raw bytes from decode
    ///
    /// # Encoding Details
    /// All integers are encoded in big-endian format.
    pub fn encode(&self) -> Vec<u8> {
        match self {
            PlainValue::Account(account) => {
                let mut buffer = [0; CONTRACT_ACCOUNT_LEN];
                buffer[..8].copy_from_slice(account.nonce.to_be_bytes().as_ref());
                buffer[8..EOA_ACCOUNT_LEN]
                    .copy_from_slice(account.balance.to_be_bytes::<32>().as_ref());
                if let Some(bytecode_hash) = account.codehash {
                    buffer[EOA_ACCOUNT_LEN..CONTRACT_ACCOUNT_LEN]
                        .copy_from_slice(bytecode_hash.as_slice());
                    buffer.to_vec()
                } else {
                    buffer[..EOA_ACCOUNT_LEN].to_vec()
                }
            }
            PlainValue::Storage(value) => value.to_be_bytes::<32>().to_vec(),
            PlainValue::Unknown(data) => data.clone(),
        }
    }

    /// Decodes a byte slice into a PlainValue.
    ///
    /// The function determines the value type based on the buffer length:
    /// - 40 bytes: EOA account (no bytecode)
    /// - 72 bytes: Contract account (with bytecode hash)
    /// - 32 bytes: Storage value
    ///
    /// Returns `PlainValue::Unknown` if the buffer length doesn't match any expected format.
    pub fn decode(buf: &[u8]) -> Self {
        match buf.len() {
            EOA_ACCOUNT_LEN => {
                let (nonce, balance) = Self::decode_account_fields(buf);
                PlainValue::Account(Account { nonce, balance, codehash: None })
            }
            CONTRACT_ACCOUNT_LEN => {
                let (nonce, balance) = Self::decode_account_fields(buf);
                let bytecode_hash = B256::from_slice(&buf[EOA_ACCOUNT_LEN..]);
                PlainValue::Account(Account { nonce, balance, codehash: Some(bytecode_hash) })
            }
            STORAGE_VALUE_LEN => PlainValue::Storage(U256::from_be_slice(buf)),
            _ => PlainValue::Unknown(buf.to_vec()),
        }
    }

    /// Helper function to decode nonce and balance from account data.
    fn decode_account_fields(buf: &[u8]) -> (u64, U256) {
        let nonce = u64::from_be_bytes(buf[..8].try_into().unwrap());
        let balance = U256::from_be_slice(&buf[8..EOA_ACCOUNT_LEN]);
        (nonce, balance)
    }
}

/// Simplified Ethereum account structure for testing.
///
/// Represents either an EOA (no bytecode hash) or a contract account (with bytecode hash).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Default)]
pub struct Account {
    /// Transaction count for this account
    pub nonce: u64,
    /// Account balance
    pub balance: U256,
    /// Keccak256 hash of the contract bytecode (None for EOAs)
    pub codehash: Option<B256>,
}

impl Account {
    /// Returns true if account is empty.
    pub fn is_empty(&self) -> bool {
        self.balance.is_zero() && self.nonce == 0 && self.codehash.is_none()
    }
}

/// Returns whether `(key, value)` is a valid, variant-matched EVM state record:
/// - Account key (20 B) with an EOA (40 B) or contract/delegated (72 B) account value (60 B or 92
///   B)
/// - Storage key (52 B) with a storage slot value (32 B) (84 B)
///
/// The total lengths `{60, 84, 92}` are pairwise distinct, so no valid SALT data entry committed
/// under `blake3(key || value)` can be re-sliced across the key/value boundary into another valid
/// pair.
///
/// # Cross-repo consensus/liveness invariant (`mega-reth`)
///
/// Because [`crate::executor::VerifiedWitness::verify`] enforces this whitelist on every occupied
/// SALT data slot, every SALT data-bucket record written by `mega-reth` MUST conform to
/// `{(20, 40), (20, 72), (52, 32)}`. If a future hardfork in `mega-reth` introduces any new data
/// record layout, this predicate must be updated (hardfork-gated, while keeping total lengths
/// pairwise distinct to prevent `kv_hash` re-slicing) **before** activation; otherwise validators
/// will reject witnesses containing the new layout and halt.
#[inline]
pub(crate) const fn is_valid_plain_kv(key: &[u8], value: &[u8]) -> bool {
    matches!(
        (key.len(), value.len()),
        (ACCOUNT_ADDRESS_LEN, EOA_ACCOUNT_LEN | CONTRACT_ACCOUNT_LEN) |
            (STORAGE_SLOT_KEY_LEN, STORAGE_VALUE_LEN)
    )
}

/// Returns an iterator over distinct contract code hashes referenced by the witness kvs.
///
/// Yields each account's `codehash` (filtering out metadata buckets, EOAs, and
/// [`KECCAK_EMPTY`]). The iterator may yield duplicates when the same codehash appears in
/// multiple accounts — callers that need uniqueness should collect into a `HashSet` or
/// sort-and-dedup.
pub fn iter_code_hashes(
    kvs: &BTreeMap<SaltKey, Option<SaltValue>>,
) -> impl Iterator<Item = B256> + '_ {
    kvs.iter()
        .filter(|(key, _)| !key.is_in_meta_bucket())
        .filter_map(|(_, salt_val)| salt_val.as_ref())
        .filter(|val| val.data_len() <= salt::MAX_SALT_VALUE_BYTES)
        .filter_map(|val| match (PlainKey::decode(val.key()), PlainValue::decode(val.value())) {
            (PlainKey::Account(_), PlainValue::Account(acc)) => {
                acc.codehash.filter(|&codehash| codehash != KECCAK_EMPTY)
            }
            _ => None,
        })
}

/// [`iter_code_hashes`], deduplicated and sorted for stable ordering — the
/// form witness fetchers want (e.g. the trace server).
pub fn collect_code_hashes(kvs: &BTreeMap<SaltKey, Option<SaltValue>>) -> Vec<B256> {
    let mut hashes: Vec<B256> = iter_code_hashes(kvs).collect();
    hashes.sort_unstable();
    hashes.dedup();
    hashes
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
        let data_bucket = salt::constant::NUM_META_BUCKETS as u32;
        entries
            .into_iter()
            .enumerate()
            .map(|(i, v)| (SaltKey::from((data_bucket, i as u64)), v))
            .collect()
    }

    /// Both forms of each key encoding must produce one specific byte layout: the witness read
    /// path uses the borrowing form and `encode()` the owning one, and they have to name the
    /// same SALT entry. Each is asserted against the literal bytes rather than against the
    /// other, so the pin still holds if `encode()` ever stops delegating — comparing the two
    /// would pass by construction while they delegate, and prove nothing.
    #[test]
    fn stack_key_encodings_match_encode() {
        let addr = Address::from([0x11; ACCOUNT_ADDRESS_LEN]);
        let slot = B256::from([0xAB; SLOT_KEY_LEN]);

        let expected_account = [0x11u8; ACCOUNT_ADDRESS_LEN];
        assert_eq!(PlainKey::account_key_bytes(&addr), expected_account);
        assert_eq!(PlainKey::Account(addr).encode(), expected_account);

        // Address first, then slot — a swapped concatenation would look up a different entry.
        let mut expected_storage = [0xABu8; STORAGE_SLOT_KEY_LEN];
        expected_storage[..ACCOUNT_ADDRESS_LEN].fill(0x11);
        assert_eq!(PlainKey::storage_key_bytes(addr, slot).as_slice(), expected_storage);
        assert_eq!(PlainKey::Storage(addr, slot).encode(), expected_storage);
    }

    #[test]
    fn test_plain_key_round_trip() {
        let addr = Address::from([0xAB; 20]);
        let slot = B256::from([0xFF; 32]);
        for (key, len) in [
            (PlainKey::Account(addr), 20),
            (PlainKey::Account(Address::ZERO), 20),
            (PlainKey::Storage(addr, slot), 52),
        ] {
            let encoded = key.encode();
            assert_eq!(encoded.len(), len);
            assert_eq!(PlainKey::decode(&encoded), key);
        }
    }

    #[test]
    fn test_plain_key_unknown_for_invalid_length() {
        let buf = vec![0u8; 10];
        let key = PlainKey::decode(&buf);
        assert!(matches!(key, PlainKey::Unknown(_)));
        assert_eq!(key.encode(), buf);
    }

    #[test]
    fn test_plain_value_round_trip() {
        let ch = Some(B256::from([0xCC; 32]));
        let acct =
            |nonce, balance, codehash| PlainValue::Account(Account { nonce, balance, codehash });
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
    }

    #[test]
    fn test_plain_value_unknown_for_invalid_length() {
        let buf = vec![0u8; 15];
        let value = PlainValue::decode(&buf);
        assert!(matches!(value, PlainValue::Unknown(_)));
        assert_eq!(value.encode(), buf);
    }

    #[test]
    fn test_account_is_empty() {
        assert!(Account::default().is_empty());
        assert!(!Account { nonce: 1, ..Account::default() }.is_empty());
        assert!(!Account { balance: U256::from(1u64), ..Account::default() }.is_empty());
        assert!(!Account { codehash: Some(B256::ZERO), ..Account::default() }.is_empty());
    }

    #[test]
    fn test_iter_code_hashes_filters_correctly() {
        let ch = B256::from([0xAB; 32]);
        let map = kvs(vec![
            Some(account_kv(1, Some(ch))),
            Some(account_kv(2, None)),               // EOA
            Some(account_kv(3, Some(KECCAK_EMPTY))), // empty codehash
            Some(storage_kv(4, 5, 42)),              // storage entry
            None,                                    // tombstone
        ]);
        assert_eq!(iter_code_hashes(&map).collect::<Vec<_>>(), vec![ch]);
    }

    #[test]
    fn test_iter_code_hashes_yields_duplicates() {
        let ch = B256::from([0xCC; 32]);
        let map = kvs(vec![Some(account_kv(1, Some(ch))), Some(account_kv(2, Some(ch)))]);
        assert_eq!(iter_code_hashes(&map).collect::<Vec<_>>(), vec![ch, ch]);
    }

    #[test]
    fn test_iter_code_hashes_empty() {
        assert_eq!(iter_code_hashes(&BTreeMap::new()).count(), 0);
    }

    #[test]
    fn test_collect_code_hashes_dedups_and_sorts() {
        let hi = B256::from([0xEE; 32]);
        let lo = B256::from([0x11; 32]);
        // Iteration order yields [hi, lo, hi]: unsorted and with a duplicate.
        let map = kvs(vec![
            Some(account_kv(1, Some(hi))),
            Some(account_kv(2, Some(lo))),
            Some(account_kv(3, Some(hi))),
        ]);
        assert_eq!(iter_code_hashes(&map).collect::<Vec<_>>(), vec![hi, lo, hi]);
        assert_eq!(collect_code_hashes(&map), vec![lo, hi]);
    }

    #[test]
    fn test_iter_code_hashes_skips_metadata_buckets() {
        let ch = B256::from([0xDD; 32]);
        let mut map = BTreeMap::new();
        map.insert(SaltKey::from((0u32, 0u64)), Some(account_kv(1, Some(ch))));
        assert!(collect_code_hashes(&map).is_empty());
    }

    #[test]
    fn test_iter_code_hashes_skips_overrunning_salt_value() {
        let ch = B256::from([0xEF; 32]);
        let mut overrun = account_kv(1, Some(ch));
        overrun.data[0] = salt::MAX_SALT_VALUE_BYTES as u8;
        assert!(overrun.data_len() > salt::MAX_SALT_VALUE_BYTES);

        let map = kvs(vec![Some(overrun), Some(account_kv(2, Some(ch)))]);
        assert_eq!(iter_code_hashes(&map).collect::<Vec<_>>(), vec![ch]);
    }

    /// Valid `(PlainKey, PlainValue)` pairs match `decode` and cannot re-slice into each other.
    #[test]
    fn test_plain_kv_encoding_non_overlap() {
        let buf = [0xAAu8; 96];
        for key_len in 0..=94 {
            for val_len in 0..=(94 - key_len) {
                let (k, v) = (&buf[..key_len], &buf[..val_len]);
                let decoded_valid = matches!(
                    (PlainKey::decode(k), PlainValue::decode(v)),
                    (PlainKey::Account(_), PlainValue::Account(_)) |
                        (PlainKey::Storage(_, _), PlainValue::Storage(_))
                );
                assert_eq!(is_valid_plain_kv(k, v), decoded_valid, "({key_len}, {val_len})");
            }
        }
        for (orig_k, orig_v) in [(20, 40), (20, 72), (52, 32)] {
            let total = orig_k + orig_v;
            for split in 0..=total {
                assert_eq!(
                    is_valid_plain_kv(&buf[..split], &buf[..total - split]),
                    split == orig_k
                );
            }
        }
    }
}
