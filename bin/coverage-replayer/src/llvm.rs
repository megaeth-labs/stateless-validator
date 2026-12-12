//! LLVM tool discovery and `.profraw` → covered-item extraction (`llvm-cov export` / `report`).
use std::{
    ffi::{OsStr, OsString},
    hash::Hasher,
    path::{Path, PathBuf},
    process::Command,
};

use eyre::{Context, Result, ensure};
use rustc_hash::FxHasher;

use crate::checkouts::{ABBREV_LEN, abbreviated_checkouts, entries};
const ITEM_UNIVERSE: &str = "regions+branch-arms/v4";
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ItemKind {
    Region,
    BranchTrue,
    BranchFalse,
}
impl ItemKind {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Region => "region",
            Self::BranchTrue => "branch-true",
            Self::BranchFalse => "branch-false",
        }
    }
}
pub(crate) fn item_id(kind: ItemKind, scoped_path: &str, span: [u32; 4]) -> u64 {
    let mut h = FxHasher::default();
    h.write(kind.as_str().as_bytes());
    h.write_u8(0xff);
    h.write(scoped_path.as_bytes());
    h.write_u8(0xff);
    for v in span {
        h.write_u32(v);
    }
    h.finish()
}
pub(crate) fn root_label(dir: &Path) -> String {
    dir.file_name().map_or_else(|| dir.display().to_string(), |n| n.to_string_lossy().into_owned())
}
pub fn universe_stamp(source_dirs: &[PathBuf]) -> String {
    let mut labels: Vec<String> = source_dirs.iter().map(|d| root_label(d)).collect();
    labels.sort();
    format!("{ITEM_UNIVERSE}:{}", labels.join(","))
}
#[derive(clap::Args, Debug, Clone)]
pub struct LlvmArgs {
    #[clap(long = "source-dir")]
    pub source_dirs: Vec<PathBuf>,
    #[clap(long)]
    pub llvm_profdata: Option<PathBuf>,
    #[clap(long)]
    pub llvm_cov: Option<PathBuf>,
}
impl LlvmArgs {
    pub fn resolve(&self) -> Result<Llvm> {
        Ok(Llvm {
            profdata: find_tool("llvm-profdata", self.llvm_profdata.as_deref())?,
            cov: find_tool("llvm-cov", self.llvm_cov.as_deref())?,
            source_dirs: resolve_source_dirs(&self.source_dirs)?,
        })
    }
}
#[derive(Debug, Clone)]
pub struct Llvm {
    pub profdata: PathBuf,
    pub cov: PathBuf,
    pub source_dirs: Vec<PathBuf>,
}
impl Llvm {
    pub fn universe(&self) -> String {
        universe_stamp(&self.source_dirs)
    }
    pub fn to_args(&self) -> Vec<OsString> {
        let mut args: Vec<OsString> = vec![
            "--llvm-profdata".into(),
            self.profdata.clone().into(),
            "--llvm-cov".into(),
            self.cov.clone().into(),
        ];
        for dir in &self.source_dirs {
            args.extend(["--source-dir".into(), dir.clone().into()]);
        }
        args
    }
    pub fn extract_covered_items(&self, exe: &Path, raw: &Path, data: &Path) -> Result<Vec<u64>> {
        self.merge_sparse(&[raw], data)?;
        self.covered_items(exe, data)
    }
    pub fn report(&self, exe: &Path, profdata: &Path) -> Result<String> {
        let out = run_tool(
            Command::new(&self.cov)
                .args(["report"])
                .arg(exe)
                .arg(format!("--instr-profile={}", profdata.display()))
                .args(&self.source_dirs),
            "llvm-cov report",
        )?;
        Ok(String::from_utf8_lossy(&out.stdout).into_owned())
    }
    pub fn merge_sparse(&self, inputs: &[impl AsRef<OsStr>], out: &Path) -> Result<()> {
        run_tool(
            Command::new(&self.profdata).args(["merge", "-sparse"]).args(inputs).arg("-o").arg(out),
            "llvm-profdata merge -sparse",
        )?;
        Ok(())
    }
    pub fn covered_items(&self, exe: &Path, profdata: &Path) -> Result<Vec<u64>> {
        let out = run_tool(
            Command::new(&self.cov)
                .arg("export")
                .arg(exe)
                .arg(format!("--instr-profile={}", profdata.display()))
                .args(["--format=text", "--skip-functions"])
                .args(&self.source_dirs),
            "llvm-cov export",
        )?;
        parse_export(&String::from_utf8_lossy(&out.stdout), &self.source_dirs)
    }
}
fn run_tool(cmd: &mut Command, what: &str) -> Result<std::process::Output> {
    let out = cmd.output().wrap_err_with(|| format!("spawn {what}"))?;
    ensure!(out.status.success(), "{what} failed: {}", String::from_utf8_lossy(&out.stderr));
    Ok(out)
}
fn resolve_source_dirs(explicit: &[PathBuf]) -> Result<Vec<PathBuf>> {
    let dirs = if explicit.is_empty() {
        let home = Path::new(env!("COVERAGE_CARGO_HOME"));
        env!("COVERAGE_DEFAULT_SCOPE")
            .split(',')
            .map(|r| detect_source_root(home, r))
            .collect::<Result<Vec<_>>>()?
    } else {
        explicit.to_vec()
    };
    let dirs = dirs.iter().map(std::path::absolute).collect::<std::io::Result<Vec<_>>>()?;
    for (i, dir) in dirs.iter().enumerate() {
        ensure!(
            !dir.components().any(|c| c == std::path::Component::ParentDir),
            "source dir {} contains `..`",
            dir.display()
        );
        ensure!(dir.is_dir(), "source dir {} does not exist", dir.display());
        let label = root_label(dir);
        if let Some(o) = dirs[..i].iter().find(|d| root_label(d) == label) {
            eyre::bail!(
                "source dirs {} and {} share the final path component {label:?}",
                o.display(),
                dir.display()
            );
        }
        if let Some((_, outer)) =
            dirs.iter().enumerate().find(|(j, d)| *j != i && dir.starts_with(d))
        {
            eyre::bail!("source dir {} lies inside {}", dir.display(), outer.display());
        }
    }
    Ok(dirs)
}
fn detect_source_root(cargo_home: &Path, root: &str) -> Result<PathBuf> {
    let (pp, rest) = root.split_once('*').expect("build.rs writes one `*` into every default root");
    let (parent, prefix) = pp.rsplit_once('/').unwrap_or(("", pp));
    let rest = rest.trim_start_matches('/');
    let (first, inside) = rest.split_once('/').unwrap_or((rest, ""));
    let mut cands: Vec<PathBuf> =
        if first.len() >= ABBREV_LEN && first.bytes().all(|b| b.is_ascii_hexdigit()) {
            abbreviated_checkouts(&cargo_home.join(parent), prefix, first)
                .into_iter()
                .map(|c| if inside.is_empty() { c } else { c.join(inside) })
                .collect()
        } else {
            entries(&cargo_home.join(parent))
                .filter(|e| e.file_name().to_string_lossy().starts_with(prefix))
                .map(|e| e.path().join(rest))
                .collect()
        };
    cands.retain(|c| c.is_dir());
    let what = format!("{root} under {}", cargo_home.display());
    match cands.len() {
        1 => Ok(cands.remove(0)),
        0 => eyre::bail!("could not find {what}; pass every --source-dir explicitly"),
        _ => eyre::bail!(
            "found {what} more than once ({}); pass every --source-dir explicitly",
            cands.iter().map(|c| c.display().to_string()).collect::<Vec<_>>().join(", ")
        ),
    }
}
fn find_tool(name: &str, cli_override: Option<&Path>) -> Result<PathBuf> {
    if let Some(p) = cli_override {
        ensure!(p.exists(), "{name} override does not exist: {}", p.display());
        return Ok(p.to_path_buf());
    }
    let rt = Command::new("rustc")
        .args(["--print", "sysroot"])
        .output()
        .ok()
        .filter(|o| o.status.success())
        .map(|o| PathBuf::from(String::from_utf8_lossy(&o.stdout).trim()));
    if let Some(t) = find_in_sysroots(
        name,
        [Some(PathBuf::from(env!("COVERAGE_RUSTC_SYSROOT"))), rt].iter().flatten(),
    ) {
        return Ok(t);
    }
    if let Ok(out) = Command::new("which").arg(name).output() &&
        out.status.success()
    {
        let p = PathBuf::from(String::from_utf8_lossy(&out.stdout).trim());
        if p.is_file() {
            return Ok(p);
        }
    }
    eyre::bail!(
        "{name} not found. Install the `llvm-tools` rustup component or pass an explicit path."
    )
}
fn find_in_sysroots<'a>(
    name: &str,
    sysroots: impl IntoIterator<Item = &'a PathBuf>,
) -> Option<PathBuf> {
    sysroots.into_iter().find_map(|s| {
        std::fs::read_dir(s.join("lib").join("rustlib"))
            .ok()?
            .flatten()
            .map(|t| t.path().join("bin").join(name))
            .find(|c| c.is_file())
    })
}
pub(crate) fn ensure_every_root_matched(filenames: &[&str], source_dirs: &[PathBuf]) -> Result<()> {
    for dir in source_dirs {
        ensure!(
            filenames.iter().any(|f| Path::new(f).starts_with(dir)),
            "llvm-cov matched no source file under {}",
            dir.display()
        );
    }
    Ok(())
}
pub fn parse_export(json: &str, source_dirs: &[PathBuf]) -> Result<Vec<u64>> {
    let mut ids = Vec::new();
    visit_covered_items(json, source_dirs, |k, p, s| ids.push(item_id(k, p, s)))?;
    ids.sort_unstable();
    ids.dedup();
    Ok(ids)
}
fn visit_covered_items(
    json: &str,
    source_dirs: &[PathBuf],
    mut visit: impl FnMut(ItemKind, &str, [u32; 4]),
) -> Result<()> {
    let root: serde_json::Value = serde_json::from_str(json).wrap_err("parse llvm-cov export")?;
    let files = root["data"][0]["files"]
        .as_array()
        .ok_or_else(|| eyre::eyre!("llvm-cov export has no data[0].files"))?;
    let names: Vec<&str> = files.iter().filter_map(|f| f["filename"].as_str()).collect();
    ensure_every_root_matched(&names, source_dirs)?;
    let nz = |v: &serde_json::Value| {
        v.as_u64().is_some_and(|n| n > 0) || v.as_f64().is_some_and(|n| n > 0.0)
    };
    let u = |v: &serde_json::Value| v.as_u64().unwrap_or(0) as u32;
    for file in files {
        let fname = file["filename"].as_str().unwrap_or_default();
        let rel = source_dirs
            .iter()
            .find_map(|d| {
                let inside = Path::new(fname).strip_prefix(d).ok()?;
                Some(Path::new(&root_label(d)).join(inside).display().to_string())
            })
            .unwrap_or_else(|| fname.to_string());
        for s in file["segments"].as_array().into_iter().flatten() {
            if s[3].as_bool().unwrap_or(false) &&
                s[4].as_bool().unwrap_or(false) &&
                !s[5].as_bool().unwrap_or(false) &&
                nz(&s[2])
            {
                visit(ItemKind::Region, &rel, [u(&s[0]), u(&s[1]), 0, 0]);
            }
        }
        for b in file["branches"].as_array().into_iter().flatten() {
            let sp = [u(&b[0]), u(&b[1]), u(&b[2]), u(&b[3])];
            if nz(&b[4]) {
                visit(ItemKind::BranchTrue, &rel, sp);
            }
            if nz(&b[5]) {
                visit(ItemKind::BranchFalse, &rel, sp);
            }
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use std::collections::HashSet;

    use super::*;
    const THEN_ONLY: &str = include_str!("../tests/data/export_then_only.json");
    const ELSE_ONLY: &str = include_str!("../tests/data/export_else_only.json");
    fn ids(json: &str, dirs: &[PathBuf]) -> HashSet<u64> {
        parse_export(json, dirs).unwrap().into_iter().collect()
    }
    #[test]
    fn export_parsing_branch_arms_regions_scoping_and_validation() {
        let scope = vec![PathBuf::from("/tmp/covfix/src")];
        let (a, b) = (ids(THEN_ONLY, &scope), ids(ELSE_ONLY, &scope));
        assert!(!a.is_subset(&b) && !b.is_subset(&a));
        let mut regions = Vec::new();
        visit_covered_items(THEN_ONLY, &scope, |k, p, s| {
            if k == ItemKind::Region {
                regions.push(format!("{p}:{}:{}", s[0], s[1]));
            }
        })
        .unwrap();
        for exp in ["src/t.rs:3:8", "src/t.rs:3:16", "src/t.rs:3:18"] {
            assert!(regions.iter().any(|r| r == exp), "missing {exp}");
        }
        for abs in ["src/t.rs:3:43", "src/t.rs:3:45", "src/t.rs:3:13"] {
            assert!(!regions.iter().any(|r| r == abs));
        }
        let moved = THEN_ONLY.replace("/tmp/covfix/src", "/another/home/.cargo/src");
        assert_eq!(a, ids(&moved, &[PathBuf::from("/another/home/.cargo/src")]));
        let two = r#"{"data":[{"files":[
            {"filename":"/r/revm-handler-8.1.0/src/lib.rs","segments":[[10,5,1,true,true,false]],"branches":[]},
            {"filename":"/r/revm-context-8.0.4/src/lib.rs","segments":[[10,5,1,true,true,false]],"branches":[]}]}]}"#;
        let dirs = [PathBuf::from("/r/revm-handler-8.1.0"), PathBuf::from("/r/revm-context-8.0.4")];
        assert_eq!(ids(two, &dirs).len(), 2);
        let merged = r#"{"data":[{"files":[{"filename":"/s/a.rs","segments":[],
            "branches":[[7,4,7,9,0,3,0,0,4],[7,4,7,9,2,0,1,1,4]]}]}]}"#;
        assert_eq!(ids(merged, &[PathBuf::from("/s")]).len(), 2);
        assert!(parse_export(r#"{"data":[{"files":[]}]}"#, &scope).is_err());
        assert!(parse_export(two, &[dirs[0].clone(), PathBuf::from("/y/src")]).is_err());
    }
    #[test]
    fn scope_resolution_stamps_and_tool_discovery() {
        let (a, b) = (PathBuf::from("/x/a"), PathBuf::from("/x/b"));
        assert_eq!(universe_stamp(&[a.clone(), b.clone()]), universe_stamp(&[b, a]));
        assert_eq!(universe_stamp(&[PathBuf::from("/x/mega")]), "regions+branch-arms/v4:mega");
        let home = tempfile::tempdir().unwrap();
        let r = "registry/src/*/revm-handler-8.1.0";
        std::fs::create_dir_all(home.path().join("registry/src/idx-a/revm-handler-8.1.0")).unwrap();
        assert!(detect_source_root(home.path(), r).is_ok());
        std::fs::create_dir_all(home.path().join("registry/src/idx-b/revm-handler-8.1.0")).unwrap();
        assert!(detect_source_root(home.path(), r).is_err());
        std::fs::create_dir_all(home.path().join("git/checkouts/opt-1/f67d87cd5c99/rust/op-revm"))
            .unwrap();
        assert_eq!(
            root_label(
                &detect_source_root(home.path(), "git/checkouts/opt-*/f67d87c/rust/op-revm")
                    .unwrap()
            ),
            "op-revm"
        );
        assert_eq!(
            resolve_source_dirs(&[]).unwrap().len(),
            env!("COVERAGE_DEFAULT_SCOPE").split(',').count()
        );
        let d = tempfile::tempdir().unwrap();
        for sub in ["a/src", "b/src", "a/src/inner"] {
            std::fs::create_dir_all(d.path().join(sub)).unwrap();
        }
        assert!(resolve_source_dirs(&[d.path().join("a/src"), d.path().join("b/src")]).is_err());
        assert!(
            resolve_source_dirs(&[d.path().join("a/src"), d.path().join("a/src/inner")]).is_err()
        );
        let here = std::env::current_dir().unwrap();
        assert_eq!(resolve_source_dirs(&[PathBuf::from("src")]).unwrap(), [here.join("src")]);
        assert!(
            resolve_source_dirs(&[Path::new("..").join(here.file_name().unwrap()).join("src")])
                .is_err()
        );
        let (sa, sb) = (d.path().join("sa"), d.path().join("sb"));
        for s in [&sa, &sb] {
            let bin = s.join("lib/rustlib/x86_64-unknown-linux-gnu/bin");
            std::fs::create_dir_all(&bin).unwrap();
            std::fs::write(bin.join("llvm-cov"), b"").unwrap();
        }
        assert!(find_in_sysroots("llvm-cov", [&sa, &sb]).unwrap().starts_with(&sa));
    }
}
