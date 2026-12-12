//! MPT witness verification for `L2ToL1MessagePasser` withdrawal storage.
use std::{
    format,
    string::{String, ToString},
    vec::Vec,
};

use alloy_consensus::Header;
use alloy_primitives::{Address, B256, Bytes, U256, address, keccak256, map::B256Map};
use alloy_rlp::Decodable;
use alloy_trie::{
    EMPTY_ROOT_HASH, HashBuilder, Nibbles,
    nodes::{BranchNode, RlpNode, TrieNode},
};
use serde::{Deserialize, Serialize};
use thiserror::Error;
pub const ADDRESS_L2_TO_L1_MESSAGE_PASSER: Address =
    address!("0x4200000000000000000000000000000000000016");
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum WithdrawalValidationError {
    #[error("Missing withdrawals_root in block header")]
    MissingWithdrawalsRoot,
    #[error("Trie operation failed: {0}")]
    TrieOperationFailed(String),
    #[error("Pre-state root mismatch: expected {expected:?}, got {actual:?}")]
    PreStateRootMismatch { expected: B256, actual: B256 },
    #[error("Post-state root mismatch: expected {expected:?}, got {actual:?}")]
    PostStateRootMismatch { expected: B256, actual: B256 },
}
type WResult<T> = Result<T, WithdrawalValidationError>;
type LeafUpdate = Option<Vec<u8>>;
type Updates = [(Nibbles, LeafUpdate)];
const KEY_NIBBLES: usize = 64;
fn trie_err(msg: impl ToString) -> WithdrawalValidationError {
    WithdrawalValidationError::TrieOperationFailed(msg.to_string())
}
fn join_path(path: &Nibbles, key: &Nibbles) -> WResult<Nibbles> {
    if path.len() + key.len() > KEY_NIBBLES {
        return Err(trie_err(format!(
            "node path at {path:?} extends past the {KEY_NIBBLES}-nibble key length"
        )));
    }
    Ok(path.join(key))
}
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct MptWitness {
    pub storage_root: B256,
    pub state: Vec<Bytes>,
}
impl MptWitness {
    pub fn verify(&self, header: &Header, storage_updates: B256Map<U256>) -> WResult<()> {
        let expected =
            header.withdrawals_root.ok_or(WithdrawalValidationError::MissingWithdrawalsRoot)?;
        let mut updates: Vec<(Nibbles, LeafUpdate)> = storage_updates
            .into_iter()
            .map(|(s, v)| {
                (
                    Nibbles::unpack(s),
                    (!v.is_zero()).then(|| alloy_rlp::encode_fixed_size(&v).to_vec()),
                )
            })
            .collect();
        updates.sort_unstable_by_key(|(p, _)| *p);
        let lin =
            Linearizer { nodes: self.state.iter().map(|n| (keccak256(n.as_ref()), n)).collect() };
        let pre = lin.compute_root(self.storage_root, &[])?;
        if pre != self.storage_root {
            return Err(WithdrawalValidationError::PreStateRootMismatch {
                expected: self.storage_root,
                actual: pre,
            });
        }
        let post =
            if updates.is_empty() { pre } else { lin.compute_root(self.storage_root, &updates)? };
        if post != expected {
            return Err(WithdrawalValidationError::PostStateRootMismatch { expected, actual: post });
        }
        Ok(())
    }
}
struct Linearizer<'a> {
    nodes: B256Map<&'a Bytes>,
}
impl Linearizer<'_> {
    fn compute_root(&self, root: B256, updates: &Updates) -> WResult<B256> {
        let mut hb = HashBuilder::default();
        if root == EMPTY_ROOT_HASH {
            add_insert_leaves(&mut hb, updates);
        } else if self.nodes.contains_key(&root) {
            self.emit_subtree(&mut hb, &RlpNode::word_rlp(&root), Nibbles::default(), updates)?;
        } else {
            return Err(trie_err(format!("witness lacks the root node {root}")));
        }
        Ok(hb.root())
    }
    fn resolve(&self, node_ref: &RlpNode) -> WResult<Option<TrieNode>> {
        let bytes: &[u8] = match node_ref.as_hash() {
            Some(h) => match self.nodes.get(&h) {
                Some(b) => b,
                None => return Ok(None),
            },
            None => node_ref,
        };
        TrieNode::decode(&mut &bytes[..]).map(Some).map_err(trie_err)
    }
    fn emit_subtree(
        &self,
        hb: &mut HashBuilder,
        node_ref: &RlpNode,
        path: Nibbles,
        updates: &Updates,
    ) -> WResult<()> {
        let Some(node) = self.resolve(node_ref)? else {
            if updates.is_empty() {
                hb.add_branch(path, node_ref.as_hash().expect("inline resolves"), false);
                return Ok(());
            }
            return Err(trie_err(format!("update descends into unwitnessed subtree at {path:?}")));
        };
        match node {
            TrieNode::EmptyRoot => Err(trie_err(format!("unexpected empty trie node at {path:?}"))),
            TrieNode::Leaf(leaf) => {
                let full = join_path(&path, &leaf.key)?;
                if full.len() != KEY_NIBBLES {
                    return Err(trie_err(format!(
                        "leaf at {full:?} does not end at the {KEY_NIBBLES}-nibble key depth"
                    )));
                }
                let (before, rest) = updates.split_at(updates.partition_point(|(p, _)| p < &full));
                add_insert_leaves(hb, before);
                if rest.first().is_none_or(|(p, _)| p != &full) {
                    hb.add_leaf(full, &leaf.value);
                }
                add_insert_leaves(hb, rest);
                Ok(())
            }
            TrieNode::Extension(ext) => {
                let b = ext_boundary(&path, &ext.key)?;
                let (before, under, after) = split_at_prefix(updates, &b);
                add_insert_leaves(hb, before);
                self.emit_subtree(hb, &ext.child, b, under)?;
                add_insert_leaves(hb, after);
                Ok(())
            }
            TrieNode::Branch(branch) => {
                let regions = child_regions(&branch, &path, updates)?;
                let mut surv = Vec::new();
                for r in &regions {
                    if self.region_survives(r, path)? {
                        surv.push(r);
                    }
                }
                if let [sole] = surv[..] &&
                    sole.updates.is_empty() &&
                    let Some(h) = sole.child.as_ref().and_then(|c| c.as_hash()) &&
                    !self.nodes.contains_key(&h)
                {
                    return Err(trie_err(format!(
                        "branch collapse at {path:?} adopts unwitnessed subtree at child {:x}",
                        sole.idx
                    )));
                }
                for r in regions {
                    let mut cp = path;
                    cp.push_unchecked(r.idx);
                    match r.child {
                        Some(c) => self.emit_subtree(hb, &c, cp, r.updates)?,
                        None => add_insert_leaves(hb, r.updates),
                    }
                }
                Ok(())
            }
        }
    }
    fn region_survives(&self, r: &ChildRegion<'_>, path: Nibbles) -> WResult<bool> {
        if r.updates.iter().any(|(_, u)| u.is_some()) {
            return Ok(true);
        }
        match &r.child {
            None => Ok(false),
            Some(c) => {
                let mut cp = path;
                cp.push_unchecked(r.idx);
                self.survives_removals(c, cp, r.updates)
            }
        }
    }
    fn survives_removals(
        &self,
        node_ref: &RlpNode,
        path: Nibbles,
        removals: &Updates,
    ) -> WResult<bool> {
        debug_assert!(removals.iter().all(|(_, u)| u.is_none()));
        if removals.is_empty() {
            return Ok(true);
        }
        let Some(node) = self.resolve(node_ref)? else {
            return Err(trie_err(format!("removal descends into unwitnessed subtree at {path:?}")));
        };
        match node {
            TrieNode::EmptyRoot => Ok(false),
            TrieNode::Leaf(l) => {
                let full = join_path(&path, &l.key)?;
                Ok(!removals.iter().any(|(p, _)| *p == full))
            }
            TrieNode::Extension(e) => {
                let b = ext_boundary(&path, &e.key)?;
                self.survives_removals(&e.child, b, split_at_prefix(removals, &b).1)
            }
            TrieNode::Branch(b) => {
                for r in child_regions(&b, &path, removals)? {
                    if self.region_survives(&r, path)? {
                        return Ok(true);
                    }
                }
                Ok(false)
            }
        }
    }
}
struct ChildRegion<'a> {
    idx: u8,
    child: Option<RlpNode>,
    updates: &'a Updates,
}
fn ext_boundary(path: &Nibbles, key: &Nibbles) -> WResult<Nibbles> {
    if key.is_empty() {
        return Err(trie_err(format!("extension with an empty key at {path:?}")));
    }
    join_path(path, key)
}
fn child_regions<'a>(
    branch: &BranchNode,
    path: &Nibbles,
    updates: &'a Updates,
) -> WResult<Vec<ChildRegion<'a>>> {
    if path.len() >= KEY_NIBBLES {
        return Err(trie_err(format!(
            "branch at {path:?} sits at the full {KEY_NIBBLES}-nibble key depth"
        )));
    }
    let (mut regions, mut rest) = (Vec::with_capacity(16), updates);
    for (idx, child) in branch.as_ref().children() {
        let (reg, tail) =
            rest.split_at(rest.partition_point(|(p, _)| p.get_unchecked(path.len()) <= idx));
        rest = tail;
        regions.push(ChildRegion { idx, child: child.cloned(), updates: reg });
    }
    if !rest.is_empty() {
        return Err(trie_err(format!("{} update(s) fell outside branch at {path:?}", rest.len())));
    }
    Ok(regions)
}
fn add_insert_leaves(hb: &mut HashBuilder, updates: &Updates) {
    for (p, u) in updates {
        if let Some(v) = u {
            hb.add_leaf(*p, v);
        }
    }
}
fn split_at_prefix<'u>(
    updates: &'u Updates,
    prefix: &Nibbles,
) -> (&'u Updates, &'u Updates, &'u Updates) {
    let lo = updates.partition_point(|(p, _)| p < prefix);
    let hi = lo + updates[lo..].partition_point(|(p, _)| p.starts_with(prefix));
    (&updates[..lo], &updates[lo..hi], &updates[hi..])
}

#[cfg(test)]
mod tests {
    use std::{collections::BTreeMap, vec};

    use WithdrawalValidationError::*;
    use alloy_primitives::b256;
    use alloy_rlp::Encodable;
    use alloy_trie::{
        nodes::{BranchNode, ExtensionNode, LeafNode},
        proof::ProofRetainer,
    };

    use super::*;
    const SLOT: B256 = b256!("0x1111111111111111111111111111111111111111111111111111111111111111");
    const SLOT_B: B256 =
        b256!("0x2111111111111111111111111111111111111111111111111111111111111111");
    const BOGUS: B256 = b256!("0xdeadbeef00000000000000000000000000000000000000000000000000000000");
    fn enc(n: &TrieNode) -> Bytes {
        let mut r = Vec::new();
        n.encode(&mut r);
        Bytes::from(r)
    }
    fn rlp(n: &TrieNode) -> RlpNode {
        n.rlp(&mut Vec::new())
    }
    fn leaf_n(k: Nibbles, v: u64) -> TrieNode {
        TrieNode::Leaf(LeafNode::new(k, alloy_rlp::encode_fixed_size(&U256::from(v)).to_vec()))
    }
    fn run(sr: B256, st: Vec<Bytes>, exp: Option<B256>, ups: &[(B256, U256)]) -> WResult<()> {
        MptWitness { storage_root: sr, state: st }.verify(
            &Header { withdrawals_root: exp, ..Default::default() },
            ups.iter().copied().collect(),
        )
    }
    fn ref_root(st: &BTreeMap<B256, U256>) -> B256 {
        let mut hb = HashBuilder::default();
        for (s, v) in st {
            hb.add_leaf(Nibbles::unpack(s), &alloy_rlp::encode_fixed_size(v));
        }
        hb.root()
    }
    #[test]
    fn unit_transitions_branches_and_malformed_shapes() {
        let leaf = |v| {
            let b = enc(&leaf_n(Nibbles::unpack(SLOT), v));
            (keccak256(&b), vec![b])
        };
        assert_eq!(run(EMPTY_ROOT_HASH, vec![], None, &[]), Err(MissingWithdrawalsRoot));
        run(EMPTY_ROOT_HASH, vec![], Some(EMPTY_ROOT_HASH), &[]).unwrap();
        let (root, state) = leaf(42);
        run(root, state.clone(), Some(root), &[]).unwrap();
        run(root, state.clone(), Some(leaf(99).0), &[(SLOT, U256::from(99u64))]).unwrap();
        run(root, state.clone(), Some(EMPTY_ROOT_HASH), &[(SLOT, U256::ZERO)]).unwrap();
        run(EMPTY_ROOT_HASH, vec![], Some(root), &[(SLOT, U256::from(42u64))]).unwrap();
        assert!(matches!(
            run(BOGUS, vec![], Some(EMPTY_ROOT_HASH), &[]),
            Err(TrieOperationFailed(_))
        ));
        assert!(matches!(
            run(root, state.clone(), Some(EMPTY_ROOT_HASH), &[]),
            Err(PostStateRootMismatch { .. })
        ));
        assert!(matches!(run(root, vec![], Some(root), &[]), Err(TrieOperationFailed(_))));
        assert!(matches!(
            run(root, vec![], Some(root), &[(SLOT, U256::from(99u64))]),
            Err(TrieOperationFailed(_))
        ));
        let mut tam = state[0].to_vec();
        *tam.last_mut().unwrap() ^= 1;
        assert!(matches!(
            run(root, vec![Bytes::from(tam)], Some(root), &[]),
            Err(TrieOperationFailed(_))
        ));
        let br_h = keccak256(enc(&TrieNode::Branch(BranchNode::new(
            vec![rlp(&leaf_n(Nibbles::default(), 7)), rlp(&leaf_n(Nibbles::default(), 8))],
            0b0110.into(),
        ))));
        let ext_r = enc(&TrieNode::Extension(ExtensionNode::new(
            Nibbles::unpack(SLOT).slice(0..63),
            RlpNode::word_rlp(&br_h),
        )));
        let pre_r = keccak256(&ext_r);
        run(pre_r, vec![ext_r.clone()], Some(pre_r), &[(SLOT_B, U256::ZERO)]).unwrap();
        let short_ext = TrieNode::Extension(ExtensionNode::new(
            Nibbles::unpack(SLOT).slice(1..63),
            RlpNode::word_rlp(&br_h),
        ));
        let split = TrieNode::Branch(BranchNode::new(
            vec![rlp(&short_ext), rlp(&leaf_n(Nibbles::unpack(SLOT_B).slice(1..), 9))],
            0b0110.into(),
        ));
        run(pre_r, vec![ext_r], Some(keccak256(enc(&split))), &[(SLOT_B, U256::from(9u64))])
            .unwrap();
        let (a, b) = (
            leaf_n(Nibbles::unpack(SLOT).slice(1..), 7),
            leaf_n(Nibbles::unpack(SLOT_B).slice(1..), 8),
        );
        let br = enc(&TrieNode::Branch(BranchNode::new(vec![rlp(&a), rlp(&b)], 0b0110.into())));
        let (broot, mut bstate) = (keccak256(&br), vec![br, enc(&a), enc(&b)]);
        let lb_r = keccak256(enc(&leaf_n(Nibbles::unpack(SLOT_B), 8)));
        run(broot, bstate.clone(), Some(lb_r), &[(SLOT, U256::ZERO)]).unwrap();
        let pre = BTreeMap::from([(SLOT, U256::from(7u64)), (SLOT_B, U256::from(8u64))]);
        for nib in [0x0u8, 0x3, 0x8, 0xF] {
            let mut k = [0x11u8; 32];
            k[0] = (nib << 4) | 0x1;
            let (slot, mut post) = (B256::from(k), pre.clone());
            post.insert(slot, U256::from(9u64));
            run(broot, bstate.clone(), Some(ref_root(&post)), &[(slot, U256::from(9u64))]).unwrap();
        }
        bstate.truncate(2);
        for upd in [(SLOT, U256::ZERO), (SLOT_B, U256::from(9u64))] {
            assert!(matches!(
                run(broot, bstate.clone(), Some(broot), &[upd]),
                Err(TrieOperationFailed(_))
            ));
        }
        let lf = leaf_n(Nibbles::unpack(SLOT), 7);
        let e0 = enc(&TrieNode::Extension(ExtensionNode::new(Nibbles::default(), rlp(&lf))));
        let sh = enc(&leaf_n(Nibbles::unpack(SLOT).slice(1..), 7));
        let o = leaf_n(Nibbles::unpack(SLOT_B).slice(1..), 8);
        let br2 = enc(&TrieNode::Branch(BranchNode::new(vec![rlp(&lf), rlp(&o)], 0b0110.into())));
        for (nodes, msg) in [
            (vec![e0, enc(&lf)], "empty key"),
            (vec![sh], "key depth"),
            (vec![br2, enc(&lf), enc(&o)], "past the 64-nibble key length"),
        ] {
            let r = keccak256(&nodes[0]);
            assert!(
                matches!(run(r, nodes, Some(B256::ZERO), &[]), Err(TrieOperationFailed(m)) if m.contains(msg))
            );
        }
    }
    #[test]
    fn linearization_matches_hash_builder_reference() {
        struct Rng(u64);
        impl Rng {
            fn next(&mut self) -> u64 {
                self.0 ^= self.0 >> 12;
                self.0 ^= self.0 << 25;
                self.0 ^= self.0 >> 27;
                self.0.wrapping_mul(0x2545_F491_4F6C_DD1D)
            }
            fn below(&mut self, n: usize) -> usize {
                (self.next() % n as u64) as usize
            }
            fn slot(&mut self) -> B256 {
                let mut b = [0u8; 32];
                for c in b.chunks_mut(8) {
                    c.copy_from_slice(&self.next().to_be_bytes());
                }
                B256::from(b)
            }
            fn near(&mut self, base: &B256) -> B256 {
                let (keep, fr, ba) =
                    (self.below(KEY_NIBBLES), Nibbles::unpack(self.slot()), Nibbles::unpack(base));
                let mut b = [0u8; 32];
                for (i, byte) in b.iter_mut().enumerate() {
                    let n = |k| if k < keep { ba.get_unchecked(k) } else { fr.get_unchecked(k) };
                    *byte = (n(2 * i) << 4) | n(2 * i + 1);
                }
                B256::from(b)
            }
            fn val(&mut self) -> U256 {
                if self.below(4) == 0 {
                    U256::from_limbs([self.next() | 1, self.next(), self.next(), self.next()])
                } else {
                    U256::from(1 + self.below(1000) as u64)
                }
            }
            fn pick(&mut self, m: &BTreeMap<B256, U256>) -> Option<B256> {
                (!m.is_empty()).then(|| *m.keys().nth(self.below(m.len())).unwrap())
            }
        }
        const CASES: usize = 6000;
        let (mut rng, mut ok, mut closed) = (Rng(0x9E37_79B9_7F4A_7C15), 0, 0);
        for case in 0..CASES {
            let mut pre = BTreeMap::new();
            for _ in 0..rng.below(26) {
                let s = match rng.pick(&pre) {
                    Some(b) if rng.below(4) != 0 => rng.near(&b),
                    _ => rng.slot(),
                };
                pre.insert(s, rng.val());
            }
            let mut ups = BTreeMap::new();
            for _ in 0..rng.below(7) {
                let s = match rng.pick(&pre) {
                    Some(b) => match rng.below(3) {
                        0 => b,
                        1 => rng.near(&b),
                        _ => rng.slot(),
                    },
                    None => rng.slot(),
                };
                ups.insert(s, if rng.below(2) == 0 { U256::ZERO } else { rng.val() });
            }
            let removes = ups.iter().any(|(s, v)| v.is_zero() && pre.contains_key(s));
            let mut post = pre.clone();
            for (s, v) in &ups {
                if v.is_zero() {
                    post.remove(s);
                } else {
                    post.insert(*s, *v);
                }
            }
            let (ukeys, mode) = (ups.keys().copied().collect::<Vec<_>>(), rng.below(5));
            let targets: Vec<B256> = match mode {
                0 => pre.keys().chain(ups.keys()).copied().collect(),
                3 => ukeys.iter().copied().filter(|_| rng.below(2) == 0).collect(),
                4 => ukeys.iter().copied().chain(rng.pick(&pre)).collect(),
                _ => ukeys,
            };
            let mut hb = HashBuilder::default().with_proof_retainer(ProofRetainer::new(
                targets.iter().map(Nibbles::unpack).collect(),
            ));
            for (s, v) in &pre {
                hb.add_leaf(Nibbles::unpack(s), &alloy_rlp::encode_fixed_size(v));
            }
            let (root, witness, ul) = (
                hb.root(),
                hb.take_proof_nodes().into_inner().into_values().collect(),
                ups.into_iter().collect::<Vec<_>>(),
            );
            match run(root, witness, Some(ref_root(&post)), &ul) {
                Ok(()) => ok += 1,
                Err(TrieOperationFailed(_)) => {
                    closed += 1;
                    assert!(mode != 0 && (removes || mode == 3), "case {case} mode {mode}");
                }
                Err(other) => panic!("case {case}: {other:?}"),
            }
        }
        assert!(ok > CASES / 2 && closed > 0);
    }
}
