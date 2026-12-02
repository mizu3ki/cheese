# Testing

Run `just check` for formatting, unit tests, local integration tests, compilation, and Clippy. Unit tests live with their modules. The local integration tests use loopback sockets and ephemeral ports.

- `crates/cheeze-engine/tests/proxy_service.rs` drives the public service API and checks SOCKS5 TCP and UDP forwarding and shutdown.
- `crates/cheeze-box/tests/cli.rs` starts the CLI as a subprocess and checks multi-hop fetch, TLS verification at each Trojan hop, and the DNS listeners, upstreams, rules, and cache lifecycle.

Run `just test-compat` for DNS behavior comparisons, all six DNS listeners with an independent upstream client, and bidirectional TLS Trojan interoperability against sing-box `v1.14.6`. The recipe downloads the matching official CLI archive for macOS or Linux on arm64 or amd64 if the cache is empty. It verifies the pinned archive digest and checks the executable's reported version. The cache lives in `target/test-compat/`.

To use an existing sing-box binary, run `SING_BOX_BIN=/path/to/sing-box just test-compat`. The same version check applies. The legacy DNS rule case sets `ENABLE_DEPRECATED_MISSING_DOMAIN_RESOLVER=true` for the reference process. The explicit resolver cases use upstream defaults.

The TLS certificates and leaf private keys in `crates/cheeze-box/tests/support/tls/` are public test fixtures for local servers.
