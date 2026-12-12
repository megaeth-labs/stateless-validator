//! Light witness deserialization for execution-only consumers (skips cryptographic proofs).
use core::{
    borrow::Borrow,
    fmt,
    hash::{Hash, Hasher},
    ops::RangeInclusive,
};
use std::{boxed::Box, collections::BTreeMap, vec::Vec};

use alloy_primitives::B256;
use hashbrown::HashMap;
use rustc_hash::FxBuildHasher;
use salt::{
    BucketId, BucketMeta, MAX_SALT_VALUE_BYTES, NodeId, SaltKey, SaltValue, bucket_metadata_key,
    constant::{MAX_SUBTREE_LEVELS, NUM_META_BUCKETS},
    traits::StateReader,
};
use serde::{Deserialize, Deserializer, Serialize};
type FxHashMap<K, V> = HashMap<K, V, FxBuildHasher>;
const METADATA_BUCKET_LEVEL: u8 = 1;
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
pub struct LightWitness {
    pub kvs: BTreeMap<SaltKey, Option<SaltValue>>,
    #[serde(with = "salt::fx_hashmap_serde")]
    pub levels: FxHashMap<BucketId, u8>,
}
impl From<&salt::SaltWitness> for LightWitness {
    fn from(w: &salt::SaltWitness) -> Self {
        Self { kvs: w.kvs.clone(), levels: w.proof.levels.clone() }
    }
}
fn decode_legacy_salt_raw<S>(
    bytes: &[u8],
    init: impl FnOnce(usize) -> S,
    mut push: impl FnMut(&mut S, SaltKey, Option<SaltValue>),
) -> Result<(S, FxHashMap<BucketId, u8>, usize), &'static str> {
    let mut p = 0usize;
    let u64_at = |p: &mut usize| -> Result<u64, &'static str> {
        let e = p.checked_add(8).ok_or("overflow")?;
        let b: [u8; 8] = bytes.get(*p..e).ok_or("EOF")?.try_into().unwrap();
        *p = e;
        Ok(u64::from_le_bytes(b))
    };
    let len_at = |p: &mut usize| usize::try_from(u64_at(p)?).map_err(|_| "len overflow");
    let nkv = len_at(&mut p)?;
    let mut state = init(nkv);
    for _ in 0..nkv {
        let key = SaltKey(u64_at(&mut p)?);
        let tag = *bytes.get(p).ok_or("EOF")?;
        p += 1;
        let val = match tag {
            0 => None,
            1 => {
                let e = p.checked_add(MAX_SALT_VALUE_BYTES).ok_or("overflow")?;
                let s = bytes.get(p..e).ok_or("EOF")?;
                if 2 + s[0] as usize + s[1] as usize > MAX_SALT_VALUE_BYTES {
                    return Err("SaltValue overrun");
                }
                p = e;
                Some(SaltValue { data: s.try_into().unwrap() })
            }
            _ => return Err("invalid Option tag"),
        };
        push(&mut state, key, val);
    }
    let comm_b = len_at(&mut p)?.checked_mul(40).ok_or("overflow")?;
    p = p.checked_add(comm_b).filter(|&x| x <= bytes.len()).ok_or("EOF")?;
    let proof_b = len_at(&mut p)?;
    p = p.checked_add(proof_b).filter(|&x| x <= bytes.len()).ok_or("EOF")?;
    let nlev = len_at(&mut p)?;
    let end = p
        .checked_add(nlev.checked_mul(5).ok_or("overflow")?)
        .filter(|&x| x <= bytes.len())
        .ok_or("EOF")?;
    let mut levels = FxHashMap::with_capacity_and_hasher(nlev.min(65_536), FxBuildHasher);
    while p < end {
        let (k, v) = (u32::from_le_bytes(bytes[p..p + 4].try_into().unwrap()), bytes[p + 4]);
        p += 5;
        if !(1..=MAX_SUBTREE_LEVELS as u8).contains(&v) ||
            (k < NUM_META_BUCKETS as BucketId && v != METADATA_BUCKET_LEVEL) ||
            levels.insert(k, v).is_some()
        {
            return Err("invalid or duplicate level");
        }
    }
    Ok((state, levels, p))
}
impl LightWitness {
    /// Decodes a [`LightWitness`] directly from bincode-legacy `SaltWitness` bytes,
    /// skipping `parents_commitments` and IPA proof bytes in O(1) without EC work.
    pub fn decode_legacy_from_salt_bytes(bytes: &[u8]) -> Result<(Self, usize), &'static str> {
        let (kvs, levels, p) = decode_legacy_salt_raw(
            bytes,
            |_| BTreeMap::new(),
            |m, k, v| {
                m.insert(k, v);
            },
        )?;
        Ok((Self { kvs, levels }, p))
    }
}
#[derive(Clone, Debug, Default, PartialEq)]
pub struct LightWitnessFromSalt(pub LightWitness);
impl<'de> Deserialize<'de> for LightWitnessFromSalt {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        from_salt_witness::deserialize(d).map(Self)
    }
}
mod from_salt_witness {
    use serde::de::{MapAccess, SeqAccess, Visitor};

    use super::*;
    pub fn deserialize<'de, D: Deserializer<'de>>(d: D) -> Result<LightWitness, D::Error> {
        let m = WitnessMirror::deserialize(d)?;
        Ok(LightWitness { kvs: m.kvs, levels: m.proof.levels })
    }
    #[derive(Deserialize)]
    struct WitnessMirror {
        kvs: BTreeMap<SaltKey, Option<SaltValue>>,
        proof: ProofMirror,
    }
    #[derive(Deserialize)]
    struct ProofMirror {
        #[serde(deserialize_with = "discard_commitments")]
        #[allow(dead_code)]
        parents_commitments: (),
        #[serde(deserialize_with = "discard_bytes")]
        #[allow(dead_code)]
        proof: (),
        #[serde(with = "salt::fx_hashmap_serde")]
        levels: FxHashMap<BucketId, u8>,
    }
    fn discard_commitments<'de, D: Deserializer<'de>>(d: D) -> Result<(), D::Error> {
        struct V;
        impl<'de> Visitor<'de> for V {
            type Value = ();
            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("NodeId -> [u8; 32] map")
            }
            fn visit_map<A: MapAccess<'de>>(self, mut a: A) -> Result<(), A::Error> {
                while a.next_entry::<NodeId, [u8; 32]>()?.is_some() {}
                Ok(())
            }
        }
        d.deserialize_map(V)
    }
    fn discard_bytes<'de, D: Deserializer<'de>>(d: D) -> Result<(), D::Error> {
        struct V;
        impl<'de> Visitor<'de> for V {
            type Value = ();
            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("byte sequence")
            }
            fn visit_bytes<E>(self, _: &[u8]) -> Result<(), E> {
                Ok(())
            }
            fn visit_seq<A: SeqAccess<'de>>(self, mut a: A) -> Result<(), A::Error> {
                while a.next_element::<u8>()?.is_some() {}
                Ok(())
            }
        }
        d.deserialize_seq(V)
    }
}
#[derive(Debug, Clone, thiserror::Error)]
#[error("{message}")]
pub struct LightWitnessError {
    pub message: &'static str,
}
macro_rules! impl_light_state_reader {
    ($ty:ty, $plain_fast:expr) => {
        impl StateReader for $ty {
            type Error = LightWitnessError;
            #[inline]
            fn value(&self, key: SaltKey) -> Result<Option<SaltValue>, Self::Error> {
                self.kvs
                    .get(&key)
                    .cloned()
                    .ok_or(LightWitnessError { message: "Key not in witness" })
            }
            fn entries(
                &self,
                _: RangeInclusive<SaltKey>,
            ) -> Result<Vec<(SaltKey, SaltValue)>, Self::Error> {
                Err(LightWitnessError { message: "Range queries not supported" })
            }
            #[inline]
            fn metadata(&self, id: BucketId) -> Result<BucketMeta, Self::Error> {
                match self.kvs.get(&bucket_metadata_key(id)) {
                    Some(Some(v)) => BucketMeta::try_from(v)
                        .map_err(|_| LightWitnessError { message: "Failed to decode metadata" }),
                    Some(None) => Err(LightWitnessError {
                        message: "Corrupt witness: metadata key maps to None",
                    }),
                    None => Err(LightWitnessError { message: "Metadata not in witness" }),
                }
            }
            fn bucket_used_slots(&self, id: BucketId) -> Result<u64, Self::Error> {
                if !salt::is_valid_data_bucket(id) {
                    return Ok(0);
                }
                let mut used = 0u64;
                for slot in 0..self.metadata(id)?.capacity {
                    if self.value(SaltKey::from((id, slot)))?.is_some() {
                        used += 1;
                    }
                }
                Ok(used)
            }
            #[inline]
            fn plain_value_fast(&self, plain_key: &[u8]) -> Result<SaltKey, Self::Error> {
                ($plain_fast)(self, plain_key)
            }
            #[inline]
            fn get_subtree_levels(&self, id: BucketId) -> Result<usize, Self::Error> {
                self.levels
                    .get(&id)
                    .map(|&l| l as usize)
                    .ok_or(LightWitnessError { message: "Bucket root not in witness" })
            }
        }
    };
}
impl_light_state_reader!(LightWitness, |_: &Self, _: &[u8]| Err(LightWitnessError {
    message: "plain_value_fast not supported",
}));
#[derive(Clone, Debug)]
enum InlineKey {
    Account([u8; 20]),
    Storage([u8; 52]),
    Other(Box<[u8]>),
}
impl InlineKey {
    #[inline]
    fn from_slice(s: &[u8]) -> Self {
        match s.len() {
            20 => Self::Account(s.try_into().unwrap()),
            52 => Self::Storage(s.try_into().unwrap()),
            _ => Self::Other(s.into()),
        }
    }
    #[inline]
    fn as_slice(&self) -> &[u8] {
        match self {
            Self::Account(b) => b,
            Self::Storage(b) => b,
            Self::Other(b) => b,
        }
    }
}
impl PartialEq for InlineKey {
    #[inline]
    fn eq(&self, o: &Self) -> bool {
        self.as_slice() == o.as_slice()
    }
}
impl Eq for InlineKey {}
impl Hash for InlineKey {
    #[inline]
    fn hash<H: Hasher>(&self, s: &mut H) {
        self.as_slice().hash(s);
    }
}
impl Borrow<[u8]> for InlineKey {
    #[inline]
    fn borrow(&self) -> &[u8] {
        self.as_slice()
    }
}
#[derive(Clone, Debug)]
pub struct LightWitnessExecutor {
    direct_lookup_tbl: FxHashMap<InlineKey, SaltKey>,
    kvs: FxHashMap<SaltKey, Option<SaltValue>>,
    meta_kvs: Vec<(SaltKey, Option<SaltValue>)>,
    levels: FxHashMap<BucketId, u8>,
}
impl From<LightWitness> for LightWitnessExecutor {
    fn from(w: LightWitness) -> Self {
        let len = w.kvs.len();
        let (mut direct_lookup_tbl, mut kvs, mut meta_kvs) = (
            FxHashMap::with_capacity_and_hasher(len, FxBuildHasher),
            FxHashMap::with_capacity_and_hasher(len, FxBuildHasher),
            Vec::new(),
        );
        for (sk, val) in w.kvs {
            if sk.is_in_meta_bucket() {
                meta_kvs.push((sk, val.clone()));
            } else if let Some(ref sv) = val {
                direct_lookup_tbl.insert(InlineKey::from_slice(sv.key()), sk);
            }
            kvs.insert(sk, val);
        }
        Self { direct_lookup_tbl, kvs, meta_kvs, levels: w.levels }
    }
}
impl_light_state_reader!(LightWitnessExecutor, |s: &Self, k: &[u8]| {
    s.direct_lookup_tbl
        .get(k)
        .copied()
        .ok_or(LightWitnessError { message: "Plain key not in witness" })
});
impl LightWitnessExecutor {
    /// Decodes directly from bincode-legacy `SaltWitness` bytes into `FxHashMap`s, skipping the
    /// intermediate `BTreeMap` and cryptographic proof bytes.
    pub fn decode_legacy_from_salt_bytes(bytes: &[u8]) -> Result<(Self, usize), &'static str> {
        let ((tbl, kvs, meta), levels, pos) = decode_legacy_salt_raw(
            bytes,
            |n| {
                let cap = n.min(262_144);
                (
                    FxHashMap::with_capacity_and_hasher(cap, FxBuildHasher),
                    FxHashMap::with_capacity_and_hasher(cap, FxBuildHasher),
                    Vec::new(),
                )
            },
            |(tbl, kvs, meta), sk, val| {
                if sk.is_in_meta_bucket() {
                    meta.push((sk, val.clone()));
                } else if let Some(ref sv) = val {
                    tbl.insert(InlineKey::from_slice(sv.key()), sk);
                }
                kvs.insert(sk, val);
            },
        )?;
        Ok((Self { direct_lookup_tbl: tbl, kvs, meta_kvs: meta, levels }, pos))
    }
    pub fn code_hashes(&self) -> Vec<B256> {
        let mut h: Vec<B256> =
            self.kvs.values().flatten().filter_map(crate::data_types::code_hash_of).collect();
        h.sort_unstable();
        h.dedup();
        h
    }
    pub fn kvs_len(&self) -> usize {
        self.kvs.len()
    }
    pub fn levels_len(&self) -> usize {
        self.levels.len()
    }
    pub(crate) fn meta_kvs(&self) -> impl Iterator<Item = (&SaltKey, &Option<SaltValue>)> {
        self.meta_kvs.iter().map(|(k, v)| (k, v))
    }
    pub fn plain_keys(&self) -> impl Iterator<Item = &[u8]> {
        self.direct_lookup_tbl.keys().map(InlineKey::as_slice)
    }
}

#[cfg(test)]
mod tests {
    use std::vec;

    use super::*;
    #[test]
    fn empty_corrupt_roundtrip_and_full_witness_decode() {
        let empty = LightWitness::default();
        assert!(empty.kvs.is_empty() && empty.levels.is_empty());
        let bad = LightWitness {
            kvs: BTreeMap::from([(bucket_metadata_key(65536), None)]),
            levels: FxHashMap::default(),
        };
        assert!(bad.metadata(65536).unwrap_err().message.contains("Corrupt witness"));
        let mut levels: FxHashMap<BucketId, u8> = HashMap::with_hasher(FxBuildHasher);
        for (k, v) in [(0u32, 1u8), (65_578, 3), (1_000_000, 4), (BucketId::MAX, 5)] {
            levels.insert(k, v);
        }
        let orig = LightWitness { kvs: BTreeMap::new(), levels };
        let b = bincode::serde::encode_to_vec(&orig, bincode::config::standard()).unwrap();
        assert_eq!(
            bincode::serde::decode_from_slice::<LightWitness, _>(&b, bincode::config::standard())
                .unwrap()
                .0,
            orig
        );
        let fx = stateless_test_utils::fixtures::TestFixtures::mainnet_shared();
        assert!(!fx.salt_witnesses.is_empty());
        for (hash, w) in &fx.salt_witnesses {
            let (exp, leg) = (
                LightWitness::from(w),
                bincode::serde::encode_to_vec(w, bincode::config::legacy()).unwrap(),
            );
            let (lw, n): (LightWitnessFromSalt, _) =
                bincode::serde::decode_from_slice(&leg, bincode::config::legacy()).unwrap();
            let (fast, fn_) = LightWitness::decode_legacy_from_salt_bytes(&leg).unwrap();
            assert_eq!((n, fn_, lw.0, fast), (leg.len(), leg.len(), exp.clone(), exp), "{hash}");
        }
        let first = fx.salt_witnesses.values().next().unwrap();
        let sb = bincode::serde::encode_to_vec(first, bincode::config::standard()).unwrap();
        let (lw, _): (LightWitnessFromSalt, _) =
            bincode::serde::decode_from_slice(&sb, bincode::config::standard()).unwrap();
        assert_eq!(lw.0, LightWitness::from(first));
        #[derive(Serialize)]
        struct RawProof {
            parents_commitments: BTreeMap<NodeId, [u8; 32]>,
            proof: Vec<u8>,
            #[serde(with = "salt::fx_hashmap_serde")]
            levels: FxHashMap<BucketId, u8>,
        }
        #[derive(Serialize)]
        struct RawWitness {
            kvs: BTreeMap<SaltKey, Option<SaltValue>>,
            proof: RawProof,
        }
        let raw = RawWitness {
            kvs: first.kvs.clone(),
            proof: RawProof {
                parents_commitments: [(7u64, [0xFF; 32]), (9u64, [0xFF; 32])].into(),
                proof: vec![0xAB; 64],
                levels: first.proof.levels.clone(),
            },
        };
        let bytes = bincode::serde::encode_to_vec(&raw, bincode::config::legacy()).unwrap();
        assert!(
            bincode::serde::decode_from_slice::<salt::SaltWitness, _>(
                &bytes,
                bincode::config::legacy()
            )
            .is_err()
        );
        let (lw, _): (LightWitnessFromSalt, _) =
            bincode::serde::decode_from_slice(&bytes, bincode::config::legacy()).unwrap();
        let ((fast, _), (exec, _)) = (
            LightWitness::decode_legacy_from_salt_bytes(&bytes).unwrap(),
            LightWitnessExecutor::decode_legacy_from_salt_bytes(&bytes).unwrap(),
        );
        assert_eq!(
            (lw.0, fast, exec.kvs_len(), exec.code_hashes()),
            (
                LightWitness::from(first),
                LightWitness::from(first),
                first.kvs.len(),
                crate::collect_code_hashes(&first.kvs)
            )
        );
    }
}
