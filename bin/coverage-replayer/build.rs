//! Captures a compile-time fingerprint of the measured build (`binary_id`) and default scope.
use std::{
    path::{Path, PathBuf},
    process::Command,
};
#[path = "build/checkouts.rs"]
mod checkouts;
#[path = "build/lockfile.rs"]
mod lockfile;
use lockfile::LockedPackage;
fn rustc(args: &[&str]) -> String {
    Command::new(std::env::var("RUSTC").unwrap_or_else(|_| "rustc".into()))
        .args(args)
        .output()
        .ok()
        .filter(|o| o.status.success())
        .map(|o| String::from_utf8_lossy(&o.stdout).into_owned())
        .unwrap_or_else(|| panic!("coverage-replayer build: `rustc {}` failed", args.join(" ")))
}
fn main() {
    let ws = Path::new("../..");
    let lock = std::fs::read_to_string(ws.join("Cargo.lock"))
        .expect("coverage-replayer build: cannot read Cargo.lock");
    let packages = lockfile::locked_packages(&lock);
    let manifests = lockfile::workspace_manifests(ws);
    let compiled = lockfile::closure(
        &packages,
        "coverage-replayer",
        &lockfile::workspace_dev_only(&manifests),
    );
    let mega_evm = compiled
        .iter()
        .filter(|p| p.name == "mega-evm")
        .find_map(|p| {
            let (repo, rev) = p.source?.rsplit_once('#')?;
            repo.contains("mega-evm.git").then(|| rev.to_string())
        })
        .expect("coverage-replayer build: no git revision for `mega-evm` in Cargo.lock");
    let rustc_vv = rustc(&["-vV"]);
    let tc: String = rustc_vv
        .lines()
        .filter(|l| {
            ["release:", "commit-hash:", "host:", "LLVM version:"].iter().any(|k| l.starts_with(k))
        })
        .collect::<Vec<_>>()
        .join(";");
    assert!(
        tc.contains("host:") && tc.contains("release:"),
        "unexpected `rustc -vV`: {rustc_vv:?}"
    );
    let cargo_home = std::env::var("CARGO_HOME").unwrap_or_else(|_| {
        format!("{}/.cargo", std::env::var("HOME").expect("neither CARGO_HOME nor HOME is set"))
    });
    let measured = std::fs::read_to_string("measured-crates.txt")
        .expect("coverage-replayer build: measured-crates.txt is missing");
    let home = Path::new(&cargo_home);
    let mut scope: Vec<String> = std::iter::once("mega-evm")
        .chain(measured.lines().map(str::trim).filter(|l| !l.is_empty() && !l.starts_with('#')))
        .flat_map(|name| {
            let locked: Vec<_> = compiled.iter().copied().filter(|p| p.name == name).collect();
            assert!(!locked.is_empty(), "measured crate `{name}` is not in Cargo.lock");
            locked.into_iter().map(move |p| source_root(p, home, name == "mega-evm"))
        })
        .collect();
    scope.sort();
    scope.dedup();
    let (sysroot, scope) = (rustc(&["--print", "sysroot"]), scope.join(","));
    let locked = compiled.iter().map(|p| p.entry).collect::<Vec<_>>().join("\n");
    let fnv = [mega_evm.as_str(), &tc, &scope, &locked]
        .into_iter()
        .flat_map(|p| p.bytes().chain([0xff]))
        .fold(0xcbf2_9ce4_8422_2325u64, |h, b| (h ^ u64::from(b)).wrapping_mul(0x0100_0000_01b3));
    let bid = format!("megaevm:{}:fnv{fnv:016x}", &mega_evm[..mega_evm.len().min(12)]);
    for (k, v) in [
        ("COVERAGE_CARGO_HOME", cargo_home.as_str()),
        ("COVERAGE_RUSTC_SYSROOT", sysroot.trim()),
        ("COVERAGE_BINARY_ID", bid.as_str()),
        ("COVERAGE_DEFAULT_SCOPE", scope.as_str()),
    ] {
        println!("cargo:rustc-env={k}={v}");
    }
    for e in ["CARGO_HOME", "HOME"] {
        println!("cargo:rerun-if-env-changed={e}");
    }
    for f in ["measured-crates.txt", "../../Cargo.lock", "../../Cargo.toml"] {
        println!("cargo:rerun-if-changed={f}");
    }
    for m in &manifests {
        println!("cargo:rerun-if-changed={}", m.display());
    }
}
fn source_root(pkg: &LockedPackage<'_>, cargo_home: &Path, whole: bool) -> String {
    let fail = || -> ! { panic!("unsupported source for `{}` ({:?})", pkg.name, pkg.source) };
    match pkg.source {
        Some(s) if s.starts_with("registry+") => {
            format!("registry/src/*/{}-{}", pkg.name, pkg.version)
        }
        Some(s) if s.starts_with("git+") => {
            let Some((url, commit)) = s.rsplit_once('#') else { fail() };
            let repo = url
                .split(['?', '#'])
                .next()
                .unwrap_or(url)
                .trim_end_matches('/')
                .rsplit('/')
                .next()
                .unwrap_or(url)
                .trim_end_matches(".git");
            let abbrev = &commit[..commit.len().min(checkouts::ABBREV_LEN)];
            let co = format!("git/checkouts/{repo}-*/{abbrev}");
            if whole {
                return co;
            }
            match crate_dir_in_checkouts(cargo_home, repo, abbrev, pkg.name) {
                Ok(d) if d.as_os_str().is_empty() => co,
                Ok(d) => format!("{co}/{}", d.display()),
                Err(why) => {
                    println!(
                        "cargo:warning=coverage-replayer: {why}; scoping `{}` by whole {repo}",
                        pkg.name
                    );
                    co
                }
            }
        }
        _ => fail(),
    }
}
fn crate_dir_in_checkouts(
    home: &Path,
    repo: &str,
    abbrev: &str,
    name: &str,
) -> Result<PathBuf, String> {
    let cands =
        checkouts::abbreviated_checkouts(&home.join("git/checkouts"), &format!("{repo}-"), abbrev);
    let mut found: Vec<PathBuf> =
        cands.iter().flat_map(|c| checkouts::crate_dirs_in(c, name)).collect();
    found.sort();
    found.dedup();
    match found.as_slice() {
        [one] => Ok(one.clone()),
        [] => Err(format!("no `{name}` crate found in {} {repo} checkout(s)", cands.len())),
        many => Err(format!("`{name}` is declared in several directories ({many:?})")),
    }
}
