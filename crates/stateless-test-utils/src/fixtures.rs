//! Pre-loaded test fixtures parsed directly from `test_data/<set>.tar.zst`.
use std::{
    collections::BTreeMap,
    fs::File,
    io::Read,
    path::{Path, PathBuf},
    sync::LazyLock,
};

use alloy_genesis::Genesis;
use alloy_primitives::{B256, BlockHash, BlockNumber, map::HashMap};
use alloy_rpc_types_eth::Block;
use eyre::{Context, Result};
use op_alloy_rpc_types::Transaction;
use revm::state::Bytecode;
use salt::SaltWitness;
use serde::{Deserialize, Serialize, de::DeserializeOwned};
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WitnessFileContent {
    pub op_attributes_hash: B256,
    pub parent_hash: BlockHash,
    pub salt_witness: SaltWitness,
}
#[derive(Debug, Clone)]
pub struct TestFixtures {
    pub data_dir: PathBuf,
    pub blocks: HashMap<BlockHash, Block<Transaction>>,
    pub block_numbers: BTreeMap<u64, BlockHash>,
    pub salt_witnesses: HashMap<BlockHash, SaltWitness>,
    pub mpt_witness_bytes: HashMap<BlockHash, Vec<u8>>,
    pub contracts: HashMap<B256, Bytecode>,
}
impl TestFixtures {
    pub fn mainnet_shared() -> &'static Self {
        static F: LazyLock<TestFixtures> = LazyLock::new(|| TestFixtures::from_archive("mainnet"));
        &F
    }
    pub fn synthetic_shared() -> &'static Self {
        static F: LazyLock<TestFixtures> =
            LazyLock::new(|| TestFixtures::from_archive("synthetic"));
        &F
    }
    fn from_archive(set: &str) -> Self {
        let (
            mut blocks,
            mut block_numbers,
            mut salt_witnesses,
            mut mpt_witness_bytes,
            mut contracts,
        ) = (
            HashMap::default(),
            BTreeMap::new(),
            HashMap::default(),
            HashMap::default(),
            HashMap::default(),
        );
        let test_data = Path::new(env!("CARGO_MANIFEST_DIR"))
            .parent()
            .unwrap()
            .parent()
            .unwrap()
            .join("test_data");
        let archive = test_data.join(format!("{set}.tar.zst"));
        let dec = zstd::stream::read::Decoder::new(File::open(&archive).expect("open archive"))
            .expect("zstd");
        for entry in tar::Archive::new(dec).entries().expect("tar entries") {
            let mut entry = entry.expect("tar entry");
            if entry.header().entry_type().is_dir() {
                continue;
            }
            let path = entry.path().expect("entry path").to_string_lossy().into_owned();
            let mut bytes = Vec::new();
            entry.read_to_end(&mut bytes).expect("read entry");
            let name = path.strip_prefix(set).and_then(|p| p.strip_prefix('/')).unwrap_or("");
            if name.strip_prefix("blocks/").is_some_and(|f| f.ends_with(".json")) {
                let block: Block<Transaction> =
                    serde_json::from_slice(&bytes).unwrap_or_else(|e| panic!("parse {path}: {e}"));
                block_numbers.insert(block.header.number, block.header.hash);
                blocks.insert(block.header.hash, block);
            } else if let Some(file) = name.strip_prefix("stateless/witness/") {
                let (stem, ext) =
                    file.rsplit_once('.').unwrap_or_else(|| panic!("bad witness {path}"));
                let (_, hash) =
                    parse_block_num_and_hash(stem).unwrap_or_else(|e| panic!("{path}: {e}"));
                match ext {
                    "salt" => {
                        let (c, _): (WitnessFileContent, _) =
                            bincode::serde::decode_from_slice(&bytes, bincode::config::legacy())
                                .expect("decode salt");
                        salt_witnesses.insert(hash, c.salt_witness);
                    }
                    "mpt" => {
                        mpt_witness_bytes.insert(hash, bytes);
                    }
                    _ => panic!("unexpected witness file {path}"),
                }
            } else if name == "contracts.txt" {
                contracts = bytes
                    .split(|&b| b == b'\n')
                    .filter(|l| !l.trim_ascii().is_empty())
                    .map(|l| serde_json::from_slice::<(B256, Bytecode)>(l).expect("parse contract"))
                    .collect();
            } else {
                panic!("unexpected entry {path} in {}", archive.display());
            }
        }
        Self {
            data_dir: test_data.join(set),
            blocks,
            block_numbers,
            salt_witnesses,
            mpt_witness_bytes,
            contracts,
        }
    }
    pub fn mpt_witness<T: DeserializeOwned>(&self, hash: &BlockHash) -> T {
        let bytes =
            self.mpt_witness_bytes.get(hash).unwrap_or_else(|| panic!("no MPT witness for {hash}"));
        bincode::serde::decode_from_slice(bytes, bincode::config::legacy()).expect("decode MPT").0
    }
    pub fn paired_blocks(&self) -> Vec<(u64, BlockHash)> {
        self.block_numbers
            .iter()
            .filter(|(_, h)| {
                self.salt_witnesses.contains_key(*h) && self.mpt_witness_bytes.contains_key(*h)
            })
            .map(|(&n, &h)| (n, h))
            .collect()
    }
    pub fn first_paired_witness<T: DeserializeOwned>(&self) -> (SaltWitness, T) {
        let (_, hash) = self.paired_blocks()[0];
        (self.salt_witnesses[&hash].clone(), self.mpt_witness(&hash))
    }
    pub fn load_genesis(&self) -> Result<Genesis> {
        load_json(self.data_dir.join("genesis.json"))
    }
    pub fn min_block(&self) -> (u64, BlockHash) {
        let (&n, &h) = self.block_numbers.first_key_value().expect("no blocks");
        (n, h)
    }
    pub fn max_block(&self) -> (u64, BlockHash) {
        let (&n, &h) = self.block_numbers.last_key_value().expect("no blocks");
        (n, h)
    }
}
pub fn parse_block_num_and_hash(input: &str) -> Result<(BlockNumber, BlockHash)> {
    let (n, h) = input.split_once('.').ok_or_else(|| eyre::eyre!("Invalid format: {input}"))?;
    Ok((n.parse()?, h.parse()?))
}
pub fn load_json<T: DeserializeOwned>(path: impl AsRef<Path>) -> Result<T> {
    let path = path.as_ref();
    let bytes = std::fs::read(path).with_context(|| format!("read {}", path.display()))?;
    serde_json::from_slice(&bytes).with_context(|| format!("parse JSON from {}", path.display()))
}

#[cfg(test)]
mod tests {
    use std::collections::{BTreeSet, HashSet};

    use super::*;
    #[test]
    fn packed_sets_are_complete() {
        for (set, fx) in [
            ("mainnet", TestFixtures::mainnet_shared()),
            ("synthetic", TestFixtures::synthetic_shared()),
        ] {
            let paired = fx.paired_blocks();
            let packed: BTreeSet<_> = paired.iter().copied().collect();
            let listed: BTreeSet<_> = std::fs::read_to_string(fx.data_dir.join("manifest.txt"))
                .unwrap()
                .lines()
                .filter(|l| !l.trim().is_empty())
                .map(|l| parse_block_num_and_hash(l.trim()).unwrap())
                .collect();
            assert_eq!(packed, listed, "{set}: archive differs from manifest.txt");
            assert!(!paired.is_empty() && !fx.contracts.is_empty());
            assert_eq!(
                (paired.len(), paired.len(), fx.blocks.len()),
                (fx.salt_witnesses.len(), fx.mpt_witness_bytes.len(), fx.block_numbers.len())
            );
            let parents: HashSet<_> =
                paired.iter().map(|(_, h)| fx.blocks[h].header.parent_hash).collect();
            assert!(parents.iter().all(|p| fx.blocks.contains_key(p)));
            assert!(
                fx.blocks.keys().all(|h| fx.salt_witnesses.contains_key(h) || parents.contains(h))
            );
        }
    }
}
