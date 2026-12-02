# Testing

Run `just check` for formatting, unit tests, local integration tests, compilation, and Clippy. Unit tests live with their modules. The local integration tests use loopback sockets and ephemeral ports.

- `crates/cheese-engine/tests/proxy_service.rs` drives the public service API and checks SOCKS5 TCP and UDP forwarding and shutdown.
- `crates/cheese-box/tests/cli.rs` starts the CLI as a subprocess and checks multi-hop fetch, TLS verification at each Trojan hop, the DNS listeners, upstreams, rules, and cache lifecycle, and shutdown with live TCP and UDP traffic over TUIC and Hysteria 2.

Run `just test-compat` for DNS behavior comparisons, all six DNS listeners with an independent upstream client, and bidirectional Trojan, TUIC, Hysteria 2, and Shadowsocks interoperability against sing-box `v1.14.6`. The recipe downloads the matching official CLI archive for macOS or Linux on arm64 or amd64 if the cache is empty. It verifies the pinned archive digest and checks the executable's reported version. The cache lives in `target/test-compat/`.

To use an existing sing-box binary, run `SING_BOX_BIN=/path/to/sing-box just test-compat`. The same version check applies. The legacy DNS rule case sets `ENABLE_DEPRECATED_MISSING_DOMAIN_RESOLVER=true` for the reference process. The explicit resolver cases use upstream defaults.

The TUIC test covers TCP and both UDP relay modes in each direction, including overlapping associations and 4 KiB datagrams. The Hysteria 2 test covers TCP and UDP with Salamander enabled in both directions. Run only the TUIC cases with `sh scripts/test-compat.sh tuic`.

The default Shadowsocks cases cover TCP and native UDP with each AEAD and Shadowsocks 2022 method and `none`, classic and SIP023 multi-user authentication, SIP023 relay chains, the SIP003 V2Ray QUIC carrier, UDP-over-TCP v1 and v2, and h2mux, smux, and yamux. Run them with `sh scripts/test-compat.sh shadowsocks_`.

Two optional Shadowsocks tests compare the Cheese Box and sing-box clients against independent servers. Supply the standalone `ssserver` with legacy methods enabled, `obfs-server`, and `v2ray-plugin`. The legacy cipher test uses TCP and native UDP for the methods supported by the standalone server. The regular transport tests also check XChaCha20 against an independent wire vector. The external plugin test exercises HTTP and TLS simple-obfs, WebSocket with and without VMess mux, and WebSocket over TLS. Each plugin carries TCP and UDP-over-TCP.

```sh
SHADOWSOCKS_RUST_SERVER_BIN=/path/to/ssserver \
SIMPLE_OBFS_SERVER_BIN=/path/to/obfs-server \
V2RAY_PLUGIN_BIN=/path/to/v2ray-plugin \
  sh scripts/test-compat.sh shadowsocks_ -- --include-ignored
```

The TLS certificates and leaf private keys in `crates/cheese-box/tests/support/tls/` are public test fixtures for local servers.
