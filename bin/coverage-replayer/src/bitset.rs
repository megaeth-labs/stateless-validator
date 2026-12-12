//! Dense `Vec<u64>` bitset over the append-only counter-id space (missing tail words = 0).
use serde::{Deserialize, Serialize};
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct BitSet {
    words: Vec<u64>,
}
impl PartialEq for BitSet {
    fn eq(&self, other: &Self) -> bool {
        let (long, short) =
            if self.words.len() >= other.words.len() { (self, other) } else { (other, self) };
        long.words.iter().enumerate().all(|(i, w)| *w == short.words.get(i).copied().unwrap_or(0))
    }
}
impl Eq for BitSet {}
impl BitSet {
    pub fn new() -> Self {
        Self::default()
    }
    pub fn from_indices(indices: impl IntoIterator<Item = u32>) -> Self {
        let mut s = Self::new();
        for i in indices {
            s.insert(i);
        }
        s.words.shrink_to_fit();
        s
    }
    pub fn insert(&mut self, idx: u32) {
        let word = (idx / 64) as usize;
        if word >= self.words.len() {
            self.words.resize(word + 1, 0);
        }
        self.words[word] |= 1u64 << (idx % 64);
    }
    pub fn count_ones(&self) -> u64 {
        self.words.iter().map(|w| w.count_ones() as u64).sum()
    }
    pub fn andnot_count(&self, other: &BitSet) -> u64 {
        self.words
            .iter()
            .enumerate()
            .map(|(i, w)| (w & !other.words.get(i).copied().unwrap_or(0)).count_ones() as u64)
            .sum()
    }
    pub fn union_with(&mut self, other: &BitSet) {
        if other.words.len() > self.words.len() {
            self.words.resize(other.words.len(), 0);
        }
        for (i, w) in other.words.iter().enumerate() {
            self.words[i] |= w;
        }
    }
    pub fn is_subset_of(&self, other: &BitSet) -> bool {
        self.words
            .iter()
            .enumerate()
            .all(|(i, w)| w & !other.words.get(i).copied().unwrap_or(0) == 0)
    }
    pub fn iter_ones(&self) -> impl Iterator<Item = u32> + '_ {
        self.words.iter().enumerate().flat_map(|(wi, &word)| {
            let base = (wi as u32) * 64;
            let mut w = word;
            std::iter::from_fn(move || {
                (w != 0).then(|| {
                    let bit = w.trailing_zeros();
                    w &= w - 1;
                    base + bit
                })
            })
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn bitset_ops_and_trailing_zero_equality() {
        let a = BitSet::from_indices([1, 5, 100, 1000]);
        let b = BitSet::from_indices([5, 100]);
        assert_eq!(a.count_ones(), 4);
        assert!(b.is_subset_of(&a) && !a.is_subset_of(&b));
        assert_eq!(a.andnot_count(&b), 2);
        let mut u = b.clone();
        u.union_with(&a);
        assert_eq!(u, a);
        assert_eq!(BitSet { words: vec![0b10, 0, 0] }, BitSet::from_indices([1]));
        assert_ne!(BitSet { words: vec![0b10, 0, 0] }, BitSet::from_indices([1, 64]));
        assert_eq!(BitSet { words: vec![0] }, BitSet::new());
    }
}
