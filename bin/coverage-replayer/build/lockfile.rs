//! `Cargo.lock` dependency-closure reader shared by `build.rs` and unit tests.
use std::{
    collections::HashMap,
    path::{Path, PathBuf},
};

use crate::checkouts::package_name;
pub struct LockedPackage<'a> {
    pub name: &'a str,
    pub version: &'a str,
    pub source: Option<&'a str>,
    pub dependencies: Vec<&'a str>,
    pub entry: &'a str,
}
pub fn locked_packages(lock: &str) -> Vec<LockedPackage<'_>> {
    lock.split("[[package]]")
        .skip(1)
        .map(|raw| {
            let entry = raw.trim();
            let field = |k: &str| {
                entry.lines().find_map(|l| {
                    l.trim().strip_prefix(k)?.strip_prefix(" = ").map(|v| v.trim_matches('"'))
                })
            };
            LockedPackage {
                name: field("name").unwrap_or_default(),
                version: field("version").unwrap_or_default(),
                source: field("source"),
                dependencies: string_array(entry, "dependencies").unwrap_or_default(),
                entry,
            }
        })
        .collect()
}
fn string_array<'a>(text: &'a str, key: &str) -> Option<Vec<&'a str>> {
    let (_, list) = text.split_once(&format!("{key} = ["))?;
    Some(
        list.split(']')
            .next()?
            .split(',')
            .map(|s| s.trim().trim_matches('"'))
            .filter(|s| !s.is_empty())
            .collect(),
    )
}
pub fn closure<'a>(
    pkgs: &'a [LockedPackage<'a>],
    root: &str,
    dev_only: &HashMap<String, Vec<String>>,
) -> Vec<&'a LockedPackage<'a>> {
    let start = pkgs
        .iter()
        .position(|p| p.name == root && p.source.is_none())
        .unwrap_or_else(|| panic!("coverage-replayer build: `{root}` is not in Cargo.lock"));
    let (mut seen, mut stack) = (vec![false; pkgs.len()], vec![start]);
    seen[start] = true;
    while let Some(i) = stack.pop() {
        let pkg = &pkgs[i];
        let skip = dev_only.get(pkg.name).filter(|_| pkg.source.is_none());
        for spec in &pkg.dependencies {
            let dep = resolve(pkgs, spec);
            if skip.is_some_and(|d| d.iter().any(|x| x == pkgs[dep].name)) || seen[dep] {
                continue;
            }
            seen[dep] = true;
            stack.push(dep);
        }
    }
    pkgs.iter().zip(seen).filter_map(|(p, r)| r.then_some(p)).collect()
}
pub fn dev_only_dependencies(manifest: &str) -> Vec<String> {
    let (mut decl, mut list, mut own): (Vec<(bool, String)>, Option<bool>, Option<usize>) =
        (Vec::new(), None, None);
    for line in manifest.lines().map(str::trim) {
        if let Some(hdr) = line.strip_prefix('[') {
            (list, own) = (None, None);
            let segs: Vec<&str> = hdr
                .trim_end_matches(']')
                .split('.')
                .map(|s| s.trim().trim_matches(['"', '\'']))
                .collect();
            if let Some(at) = segs.iter().position(|s| s.ends_with("dependencies")) {
                let dev = segs[at] == "dev-dependencies";
                match segs.get(at + 1) {
                    Some(n) => {
                        decl.push((dev, (*n).into()));
                        own = Some(decl.len() - 1);
                    }
                    None => list = Some(dev),
                }
            }
            continue;
        }
        let Some((k, v)) = line.split_once('=') else { continue };
        if let Some(at) = own {
            if k.trim() == "package" {
                decl[at].1 = v.trim().trim_matches('"').into();
            }
        } else if let Some(dev) = list {
            let renamed = v.split_once("package = \"").and_then(|(_, r)| r.split('"').next());
            let name = renamed.unwrap_or_else(|| k.trim().split('.').next().unwrap_or(""));
            decl.push((dev, name.into()));
        }
    }
    decl.iter()
        .filter(|(d, n)| *d && !decl.iter().any(|(d2, n2)| !d2 && n2 == n))
        .map(|(_, n)| n.clone())
        .collect()
}
fn read(path: &Path) -> String {
    std::fs::read_to_string(path).unwrap_or_else(|e| panic!("read {}: {e}", path.display()))
}
pub fn workspace_manifests(root: &Path) -> Vec<PathBuf> {
    string_array(&read(&root.join("Cargo.toml")), "members")
        .expect("workspace Cargo.toml lists no members")
        .into_iter()
        .map(|m| root.join(m).join("Cargo.toml"))
        .collect()
}
pub fn workspace_dev_only(manifests: &[PathBuf]) -> HashMap<String, Vec<String>> {
    manifests
        .iter()
        .map(|p| {
            let m = read(p);
            let n = package_name(&m).unwrap_or_else(|| panic!("{} has no name", p.display()));
            (n.into(), dev_only_dependencies(&m))
        })
        .collect()
}
fn resolve(pkgs: &[LockedPackage<'_>], spec: &str) -> usize {
    let (sn, src) =
        spec.split_once(" (").map_or((spec, None), |(h, s)| (h, Some(s.trim_end_matches(')'))));
    let (name, ver) = sn.split_once(' ').map_or((sn, None), |(n, v)| (n, Some(v)));
    fn unpin(s: &str) -> &str {
        s.split('#').next().unwrap_or(s)
    }
    let mut m = pkgs.iter().enumerate().filter(|(_, p)| {
        p.name == name &&
            ver.is_none_or(|v| p.version == v) &&
            src.is_none_or(|s| p.source.is_some_and(|o| unpin(o) == unpin(s)))
    });
    match (m.next(), m.next()) {
        (Some((i, _)), None) => i,
        _ => panic!("Cargo.lock dependency `{spec}` names no single package"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    const LOCK: &str = r#"
version = 4
[[package]]
name = "coverage-replayer"
version = "1.0.0"
dependencies = ["revm-handler 2.0.0", "shared"]
[[package]]
name = "other-bin"
version = "1.0.0"
dependencies = ["revm-handler 1.0.0", "shared"]
[[package]]
name = "revm-handler"
version = "1.0.0"
source = "registry+https://github.com/rust-lang/crates.io-index"
[[package]]
name = "revm-handler"
version = "2.0.0"
source = "registry+https://github.com/rust-lang/crates.io-index"
dependencies = ["op-revm 3.0.0 (git+https://github.com/org/optimism?rev=abc)"]
[[package]]
name = "op-revm"
version = "3.0.0"
source = "git+https://github.com/org/optimism?rev=abc#abcdef0123456789"
[[package]]
name = "op-revm"
version = "3.0.0"
source = "registry+https://github.com/rust-lang/crates.io-index"
[[package]]
name = "shared"
version = "0.1.0"
source = "registry+https://github.com/rust-lang/crates.io-index"
"#;
    #[test]
    fn closure_dev_only_and_workspace_isolation() {
        let pkgs = locked_packages(LOCK);
        let names = |ps: &[&LockedPackage<'_>]| -> Vec<String> {
            ps.iter().map(|p| format!("{} {} {:?}", p.name, p.version, p.source)).collect()
        };
        let reg = "Some(\"registry+https://github.com/rust-lang/crates.io-index\")";
        let git = Some("git+https://github.com/org/optimism?rev=abc#abcdef0123456789");
        assert_eq!(
            names(&closure(&pkgs, "coverage-replayer", &HashMap::new())),
            [
                "coverage-replayer 1.0.0 None".to_string(),
                format!("revm-handler 2.0.0 {reg}"),
                format!("op-revm 3.0.0 {git:?}"),
                format!("shared 0.1.0 {reg}"),
            ]
        );
        let m = "[package]\nname = \"coverage-replayer\"\n[dependencies]\nboth = \"1\"\n\
            [dev-dependencies]\nshared = { path = \"../shared\" }\nboth = \"1\"\n\
            renamed = { package = \"tester\", version = \"1\" }\n";
        assert_eq!(dev_only_dependencies(m), ["shared", "tester"]);
        let d = "[dependencies.both]\nversion = \"1\"\n[target.'cfg(unix)'.dev-dependencies]\n\
            both = \"1\"\n[dev-dependencies.alias]\nversion = \"1\"\npackage = \"tester\"\n";
        assert_eq!(dev_only_dependencies(d), ["tester"]);
        let dev = HashMap::from([("coverage-replayer".into(), vec!["shared".into()])]);
        let reached = names(&closure(&pkgs, "coverage-replayer", &dev));
        assert!(
            !reached.iter().any(|p| p.starts_with("shared ")) &&
                reached.iter().any(|p| p.starts_with("op-revm "))
        );
        let root = Path::new(concat!(env!("CARGO_MANIFEST_DIR"), "/../.."));
        let real_lock = std::fs::read_to_string(root.join("Cargo.lock")).unwrap();
        let real_pkgs = locked_packages(&real_lock);
        let real_dev = workspace_dev_only(&workspace_manifests(root));
        let real = closure(&real_pkgs, "coverage-replayer", &real_dev);
        assert!(real.iter().any(|p| p.name == "stateless-common"));
        for absent in
            ["debug-trace-server", "stateless-validator", "stateless-test-utils", "jsonrpsee"]
        {
            assert!(!real.iter().any(|p| p.name == absent));
        }
    }
}
