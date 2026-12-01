[default]
build:
    cargo build -p cheeze-box

fmt-check:
    cargo fmt --all -- --check

test:
    cargo test --workspace

cargo-check:
    cargo check --workspace --all-targets

clippy:
    cargo clippy --workspace --all-targets -- -D warnings

check: fmt-check test cargo-check clippy
