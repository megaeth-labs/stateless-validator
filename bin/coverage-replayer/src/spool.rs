//! On-disk spool entries: checksummed raw binary envelope + fast block JSON parsing.
use std::{
    fs,
    hash::Hasher,
    path::{Path, PathBuf},
};

use alloy_primitives::{B256, Bytes};
use alloy_rpc_types_eth::Block;
use eyre::{Context, Result, ensure};
use op_alloy_rpc_types::Transaction as OpTransaction;
use rustc_hash::FxHasher;
use serde::{Deserialize, Serialize};
use stateless_common::atomic_write::{TEMP_SUFFIX, write_atomic, write_scratch};
use stateless_core::LightWitness;
const SPOOL_MAGIC: &[u8; 4] = b"SVSP";
#[derive(Serialize, Deserialize)]
pub struct SpoolEntry {
    pub block_json: Bytes,
    pub light_witness: LightWitness,
    pub code_hashes: Vec<B256>,
}
fn spool_checksum(payload: &[u8]) -> u64 {
    let mut h = FxHasher::default();
    h.write(payload);
    h.finish()
}
impl SpoolEntry {
    pub fn write_to(&self, path: &Path) -> Result<()> {
        let mut buf = Vec::with_capacity(self.block_json.len() + 4096);
        buf.extend_from_slice(SPOOL_MAGIC);
        buf.extend_from_slice(&[0u8; 8]);
        buf.extend_from_slice(&(self.block_json.len() as u64).to_le_bytes());
        buf.extend_from_slice(&self.block_json);
        crate::store::encode_into(&(&self.light_witness, &self.code_hashes), &mut buf)?;
        let cs = spool_checksum(&buf[12..]).to_le_bytes();
        buf[4..12].copy_from_slice(&cs);
        write_scratch(path, &buf)
    }
    fn parse_envelope<'a>(path: &Path, f: &'a [u8]) -> Result<(&'a [u8], LightWitness, Vec<B256>)> {
        ensure!(
            f.len() >= 20 && &f[..4] == SPOOL_MAGIC,
            "spool entry {} bad magic",
            path.display()
        );
        let exp = u64::from_le_bytes(f[4..12].try_into().unwrap());
        ensure!(
            spool_checksum(&f[12..]) == exp,
            "spool entry {} checksum mismatch",
            path.display()
        );
        let blen = u64::from_le_bytes(f[12..20].try_into().unwrap()) as usize;
        let end = 20usize
            .checked_add(blen)
            .filter(|&e| e <= f.len())
            .ok_or_else(|| eyre::eyre!("spool entry {} truncated block_json", path.display()))?;
        let (light_witness, code_hashes) = crate::store::decode(&f[end..])
            .wrap_err_with(|| format!("decode spool entry {}", path.display()))?;
        Ok((&f[20..end], light_witness, code_hashes))
    }
    #[cfg(test)]
    fn read_from(path: &Path) -> Result<Self> {
        let f = fs::read(path).wrap_err_with(|| format!("read spool entry {}", path.display()))?;
        let (bj, light_witness, code_hashes) = Self::parse_envelope(path, &f)?;
        Ok(Self { block_json: Bytes::copy_from_slice(bj), light_witness, code_hashes })
    }
    pub fn open(path: &Path, block: u64) -> Result<(Block<OpTransaction>, Self)> {
        let f = fs::read(path).wrap_err_with(|| format!("read spool entry {}", path.display()))?;
        let (bj, light_witness, code_hashes) = Self::parse_envelope(path, &f)?;
        let parsed = stateless_common::parse_block_json_serial(bj)
            .wrap_err_with(|| format!("spool entry {} holds no parsable block", path.display()))?;
        ensure!(
            parsed.header.inner.number == block,
            "spool entry {} holds block {}, expected {block}",
            path.display(),
            parsed.header.inner.number
        );
        Ok((parsed, Self { block_json: Bytes::new(), light_witness, code_hashes }))
    }
}
#[derive(Debug, Clone)]
pub struct DataDir {
    pub root: PathBuf,
}
impl DataDir {
    pub fn new(root: impl Into<PathBuf>) -> Self {
        Self { root: root.into() }
    }
    pub fn ensure_layout(&self) -> Result<()> {
        for d in [self.spool(), self.codes(), self.tmp(), self.archive_profiles()] {
            fs::create_dir_all(&d)?;
        }
        Ok(())
    }
    pub fn spool(&self) -> PathBuf {
        self.root.join("spool")
    }
    pub fn codes(&self) -> PathBuf {
        self.root.join("codes")
    }
    pub fn tmp(&self) -> PathBuf {
        self.root.join("tmp")
    }
    pub fn archive_profiles(&self) -> PathBuf {
        self.root.join("archive/profiles")
    }
    pub fn store_path(&self) -> PathBuf {
        self.root.join("store.redb")
    }
    pub fn manifest_path(&self) -> PathBuf {
        self.root.join("manifest.json")
    }
    pub fn spool_entry(&self, b: u64) -> PathBuf {
        self.spool().join(format!("{b}.bin"))
    }
    pub fn block_profraw(&self, b: u64) -> PathBuf {
        self.tmp().join(format!("block_{b}.profraw"))
    }
    pub fn block_profdata(&self, b: u64) -> PathBuf {
        self.tmp().join(format!("block_{b}.profdata"))
    }
    pub fn code_file(&self, h: &B256) -> PathBuf {
        self.codes().join(format!("{h:x}.bin"))
    }
    pub fn archived_profile(&self, pk: u64) -> PathBuf {
        self.archive_profiles().join(format!("{pk:016x}.profdata.zst"))
    }
    pub fn archive_profile(&self, pk: u64, profdata: &Path) -> Result<()> {
        let b =
            fs::read(profdata).wrap_err_with(|| format!("read profile {}", profdata.display()))?;
        write_atomic(&self.archived_profile(pk), &zstd::encode_all(&b[..], 3)?)
    }
    pub fn read_archived_profile(&self, pk: u64) -> Result<Vec<u8>> {
        let p = self.archived_profile(pk);
        let c = fs::read(&p).wrap_err_with(|| {
            format!("archived profile missing for pattern {pk:016x}: {}", p.display())
        })?;
        zstd::decode_all(&c[..]).wrap_err_with(|| format!("decompress {}", p.display()))
    }
    pub fn clear_leftovers(&self) -> usize {
        let mut n = remove_files(&self.tmp(), |_| true);
        for d in [self.spool(), self.codes(), self.archive_profiles()] {
            n += remove_files(&d, |name| name.ends_with(TEMP_SUFFIX));
        }
        n
    }
    pub fn ensure_contracts_cached(
        &self,
        hashes: &[B256],
        cache: &mut alloy_primitives::map::HashMap<B256, revm::state::Bytecode>,
    ) -> Result<()> {
        for h in hashes {
            if !cache.contains_key(h) {
                let p = self.code_file(h);
                let b = fs::read(&p).wrap_err_with(|| format!("missing code {}", p.display()))?;
                cache.insert(*h, revm::state::Bytecode::new_raw(b.into()));
            }
        }
        Ok(())
    }
}
fn remove_files(dir: &Path, pred: impl Fn(&str) -> bool) -> usize {
    let Ok(rd) = fs::read_dir(dir) else { return 0 };
    rd.flatten()
        .filter(|e| pred(&e.file_name().to_string_lossy()))
        .filter(|e| fs::remove_file(e.path()).is_ok())
        .count()
}

#[cfg(test)]
mod tests {
    use stateless_test_utils::fixtures::TestFixtures;

    use super::*;
    fn entry(b: &[u8]) -> SpoolEntry {
        SpoolEntry {
            block_json: Bytes::copy_from_slice(b),
            light_witness: LightWitness::default(),
            code_hashes: vec![B256::repeat_byte(3)],
        }
    }
    #[test]
    fn spool_checksum_open_and_clear_leftovers() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("1.bin");
        entry(&[0xA5; 4096]).write_to(&path).unwrap();
        assert!(SpoolEntry::read_from(&path).is_ok());
        let clean = fs::read(&path).unwrap();
        for at in [0, 6, clean.len() / 2, clean.len() - 1] {
            let mut d = clean.clone();
            d[at] ^= 1;
            fs::write(&path, &d).unwrap();
            assert!(SpoolEntry::read_from(&path).is_err());
        }
        let bad = dir.path().join("7.bin");
        entry(b"not json").write_to(&bad).unwrap();
        assert!(SpoolEntry::open(&bad, 7).is_err());
        let fx = TestFixtures::mainnet_shared();
        let (n, hash) = fx.paired_blocks()[0];
        entry(&serde_json::to_vec(&fx.blocks[&hash]).unwrap()).write_to(&bad).unwrap();
        assert_eq!(SpoolEntry::open(&bad, n).unwrap().0.header.inner.number, n);
        assert!(SpoolEntry::open(&bad, n + 1).is_err());
        let dirs = DataDir::new(dir.path().join("dd"));
        dirs.ensure_layout().unwrap();
        for (p, b) in [
            (dirs.block_profraw(5), &b"raw"[..]),
            (dirs.block_profdata(5), b"sparse"),
            (dirs.codes().join("ab.bin.123.0.tmp"), b"junk"),
            (dirs.code_file(&B256::repeat_byte(1)), b"code"),
            (dirs.spool_entry(9), b"entry"),
        ] {
            fs::write(p, b).unwrap();
        }
        assert_eq!((dirs.clear_leftovers(), fs::read_dir(dirs.tmp()).unwrap().count()), (3, 0));
        assert!(dirs.code_file(&B256::repeat_byte(1)).exists() && dirs.spool_entry(9).exists());
    }
}
