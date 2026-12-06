# AGENTS.md

Stateless validator workspace for MegaETH containing three binaries: `stateless-validator` (chain-following validator), `debug-trace-server` (debug/trace RPC server), and `coverage-replayer` (offline coverage tool).
See `Cargo.toml` for workspace layout and dependencies, `README.md` for architecture, trust model, operator runbooks, and metrics, `REVIEW.md` for the domain PR review rubric, and `.github/workflows/build-and-test.yml` for the CI matrix.

## Build, Test & Lint

```bash
cargo test
cargo test -p stateless-core --no-default-features --lib
cargo fmt --all --check
cargo clippy --workspace --all-targets --all-features -- -D warnings
cargo clippy -p coverage-replayer --all-targets --all-features -- --cfg coverage_replayer_instrumented -D warnings
cargo sort --check --workspace --grouped --order package,workspace,lints,profile,bin,benches,dependencies,dev-dependencies,features
deslop-please
deslop-please --all-features
deslop-please --no-default-features
RUSTFLAGS="--cfg coverage_replayer_instrumented" deslop-please --all-features
```

## Conventions

- **`no-std` targets**: `stateless-core` is cross-compiled in CI for `riscv64imac-unknown-none-elf` and `wasm32-unknown-unknown` with `--no-default-features`.
  Keep `std`-only code gated behind `#[cfg(feature = "std")]`.
- **`deslop-please`**: Architectural lints run in CI without an allowlist.
  Resolve `module-cycle`, `tangle`, `field-leak`, `shallow-module`, `wide-directory`, and `long-file` from first principles rather than mechanical moves or dummy re-exports.
- **Dependencies & formatting**: The workspace uses `nightly-2026-04-23` (edition 2024, MSRV 1.94) and `rustfmt.toml`.
  Use `default-features = false` for new workspace dependencies and keep `Cargo.toml` dependencies grouped by family and sorted alphabetically (`cargo sort`).
- **Persistence & serialization**: Each binary owns its own redb store (`ValidatorDB`, `ServerDB`, and `coverage-replayer`'s pattern store); do not create ad-hoc DB files.
  Do not mix `bincode` v2 configs: RPC witnesses use `bincode::config::legacy()`, while local DB storage uses `bincode::config::standard()`.
- **Git & PRs**: Name branches `{developer}/{category}/{description}` (for example `alice/feat/add-cache`).
  Use conventional commit PR titles (`fix!:` or a `BREAKING CHANGE:` footer when breaking CLI flags or public APIs so `CHANGELOG.md` captures it).
  PRs squash-merge onto `main` using the PR description as the commit message.
  Review the full working tree before committing, ask before including unrelated changes, and test every logic change.
- **Workspace hygiene**: Put one sentence per line in Markdown files.
  New workspace crates need `LICENSE-APACHE` and `LICENSE-MIT` symlinks to the repo root plus `license.workspace = true`.
