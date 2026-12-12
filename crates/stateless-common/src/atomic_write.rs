//! Atomic temp-file + rename whole-file writes (`write_atomic` with fsync, `write_scratch`
//! without).
use std::{
    fs,
    io::Write as _,
    path::Path,
    sync::atomic::{AtomicU64, Ordering},
};

use eyre::{Result, WrapErr};
pub const TEMP_SUFFIX: &str = ".tmp";
pub fn write_atomic(path: &Path, bytes: &[u8]) -> Result<()> {
    write_renamed(path, bytes, true)
}
pub fn write_scratch(path: &Path, bytes: &[u8]) -> Result<()> {
    write_renamed(path, bytes, false)
}
fn write_renamed(path: &Path, bytes: &[u8], durable: bool) -> Result<()> {
    static SEQ: AtomicU64 = AtomicU64::new(0);
    let tmp = path.with_file_name(format!(
        "{}.{}.{}{TEMP_SUFFIX}",
        path.file_name().and_then(|n| n.to_str()).unwrap_or("file"),
        std::process::id(),
        SEQ.fetch_add(1, Ordering::Relaxed),
    ));
    let res = (|| -> Result<()> {
        let mut f = fs::File::create(&tmp).wrap_err_with(|| format!("create {}", tmp.display()))?;
        f.write_all(bytes).wrap_err_with(|| format!("write {}", tmp.display()))?;
        if durable {
            f.sync_all().wrap_err_with(|| format!("fsync {}", tmp.display()))?;
        }
        drop(f);
        fs::rename(&tmp, path).wrap_err_with(|| format!("rename to {}", path.display()))?;
        if durable &&
            let Some(parent) = path.parent() &&
            let Ok(d) = fs::File::open(parent)
        {
            let _ = d.sync_all();
        }
        Ok(())
    })();
    if res.is_err() {
        let _ = fs::remove_file(&tmp);
    }
    res
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_support::ScratchDir;
    #[test]
    fn atomic_and_scratch_writes_clean_up_temps() {
        let temps = |d: &Path| {
            fs::read_dir(d)
                .unwrap()
                .flatten()
                .filter(|e| e.file_name().to_string_lossy().ends_with(TEMP_SUFFIX))
                .count()
        };
        let dir = ScratchDir::new("atomic-write");
        let target = dir.path().join("out.bin");
        write_atomic(&target, b"first").unwrap();
        write_scratch(&target, b"second").unwrap();
        assert_eq!((fs::read(&target).unwrap(), temps(dir.path())), (b"second".to_vec(), 0));
        let occ = dir.path().join("occupied");
        fs::create_dir(&occ).unwrap();
        assert!(
            write_atomic(&occ, b"x").is_err() &&
                write_scratch(&occ, b"x").is_err() &&
                temps(dir.path()) == 0
        );
    }
}
