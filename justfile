[default]
build:
    cargo build -p cheeze-box

fmt-check:
    cargo fmt --all -- --check

test:
    cargo test --workspace

test-compat:
    sh scripts/test-compat.sh

cargo-check:
    cargo check --workspace --all-targets

clippy:
    cargo clippy --workspace --all-targets -- -D warnings

check: fmt-check test cargo-check clippy
