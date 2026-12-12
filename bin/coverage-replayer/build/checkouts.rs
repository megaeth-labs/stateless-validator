//! Cargo git checkout layout helpers shared between `build.rs` and runtime scope resolution.
use std::path::{Path, PathBuf};
pub const ABBREV_LEN: usize = 7;
pub fn entries(dir: &Path) -> impl Iterator<Item = std::fs::DirEntry> + use<> {
    std::fs::read_dir(dir).into_iter().flatten().flatten()
}
pub fn abbreviated_checkouts(clones: &Path, clone_prefix: &str, abbrev: &str) -> Vec<PathBuf> {
    let mut found: Vec<PathBuf> = entries(clones)
        .filter(|c| c.file_name().to_string_lossy().starts_with(clone_prefix))
        .flat_map(|c| entries(&c.path()))
        .filter(|co| co.file_name().to_string_lossy().starts_with(abbrev))
        .map(|co| co.path())
        .filter(|co| co.is_dir())
        .collect();
    found.sort();
    found
}
#[allow(dead_code, reason = "build.rs only")]
pub fn crate_dirs_in(checkout: &Path, name: &str) -> Vec<PathBuf> {
    let (mut found, mut pending) = (Vec::new(), vec![PathBuf::new()]);
    while let Some(rel) = pending.pop() {
        let dir = checkout.join(&rel);
        if std::fs::read_to_string(dir.join("Cargo.toml"))
            .is_ok_and(|m| package_name(&m) == Some(name))
        {
            found.push(rel.clone());
        }
        for e in entries(&dir) {
            let skip = matches!(e.file_name().to_str(), Some(".git" | "target" | "node_modules"));
            if !skip && e.file_type().is_ok_and(|t| t.is_dir()) {
                pending.push(rel.join(e.file_name()));
            }
        }
    }
    found.sort();
    found
}
pub fn package_name(manifest: &str) -> Option<&str> {
    let mut in_pkg = false;
    manifest.lines().map(str::trim).find_map(|line| {
        if line.starts_with('[') {
            in_pkg = line.trim_matches(['[', ']']).trim() == "package";
            return None;
        }
        let (k, v) = line.split_once('=').filter(|_| in_pkg)?;
        (k.trim() == "name").then(|| v.trim().trim_matches('"'))
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn checkouts_and_crate_dirs_discovery() {
        let clones = tempfile::tempdir().unwrap();
        for p in [
            "optimism-b/f67d87cd5c99",
            "optimism-a/f67d87c",
            "optimism-a/0000000",
            "mega-evm-c/f67d87c",
        ] {
            std::fs::create_dir_all(clones.path().join(p)).unwrap();
        }
        assert_eq!(
            abbreviated_checkouts(clones.path(), "optimism-", "f67d87c"),
            ["optimism-a/f67d87c", "optimism-b/f67d87cd5c99"].map(|p| clones.path().join(p))
        );
        let co = tempfile::tempdir().unwrap();
        let write = |d: &str, t: &str| {
            std::fs::create_dir_all(co.path().join(d)).unwrap();
            std::fs::write(co.path().join(d).join("Cargo.toml"), t).unwrap();
        };
        write("rust/op-revm", "[package]\nname  =  \"op-revm\"\nversion = \"1\"\n");
        write("rust/other", "[package]\nname = \"other\"\n[dependencies]\nop-revm = \"1\"\n");
        write("target/op-revm", "[package]\nname = \"op-revm\"\n");
        write(".git/op-revm", "[package]\nname = \"op-revm\"\n");
        assert_eq!(crate_dirs_in(co.path(), "op-revm"), [PathBuf::from("rust/op-revm")]);
        write("vendor/op-revm", "[package]\nname = \"op-revm\"\n");
        assert_eq!(
            crate_dirs_in(co.path(), "op-revm"),
            [PathBuf::from("rust/op-revm"), PathBuf::from("vendor/op-revm")]
        );
        write("", "[package]\nname = \"root-crate\"\n");
        assert_eq!(crate_dirs_in(co.path(), "root-crate"), [PathBuf::new()]);
        assert!(crate_dirs_in(co.path(), "absent").is_empty());
    }
}
