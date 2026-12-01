# Build the kona-validator binary (opt-in `kona` feature / Kona execution backend).
build-kona-validator:
    cargo build --release --features kona --bin kona-validator

# Full kona-validator test suite: kona unit fixture sweeps + mega-evm/kona integration.
test-kona-validator:
    cargo test -p stateless-validator --features kona
