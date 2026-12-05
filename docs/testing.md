# Testing

Run `just check` for formatting, unit tests, local integration tests, compilation, and Clippy. Unit tests live with their modules. The local integration tests use loopback sockets and ephemeral ports.

The default `cheese-box` build includes NaiveProxy. On the first build, `cheese-cronet-sys` downloads and verifies a prebuilt static Cronet library for Cargo's target from the pinned [Cheese Cronet release](https://github.com/mizu3ki/cheese-cronet/releases). It caches the library under Cargo home. To use an unpacked matching library for an offline build, set `CHEESE_CRONET_LIB_DIR`. Use `cargo build -p cheese-box --no-default-features` for a build without NaiveProxy.

- `crates/cheese-engine/tests/proxy_service.rs` drives the public service API and checks SOCKS5 TCP and UDP forwarding and shutdown.
- `crates/cheese-box/tests/cli.rs` starts the CLI as a subprocess and checks multi-hop fetch, TLS verification at each Trojan hop, the DNS listeners, upstreams, rules, and cache lifecycle, and shutdown with live TCP and UDP traffic over TUIC and Hysteria 2.
- The NaiveProxy CLI test checks concurrent HTTP/2 TCP streams through a SOCKS detour, TLS with a short-lived test CA, TCP half-close, and rejected credentials.

Run `just test-compat` or `cargo xtask test-compat` for DNS behavior comparisons, all six DNS listeners with an independent upstream client, and bidirectional Trojan, TUIC, Hysteria 2, and Shadowsocks interoperability against sing-box `v1.14.6`.

The runner initializes the pinned Git submodules under `third_party/` as needed and builds sing-box, Mihomo `v1.19.34`, and `v2ray-plugin v1.5.0` with Go. CI uses Go 1.27.1. The first build needs network access to fetch source and Go modules. Built executables are cached in `target/test-compat/source-builds/` by submodule commit, Go toolchain and host platform, and build flags.

Set `SING_BOX_BIN` to an existing sing-box `v1.14.6` executable to use a specific release build. The legacy DNS rule case sets `ENABLE_DEPRECATED_MISSING_DOMAIN_RESOLVER=true` for the reference process. The explicit resolver cases use upstream defaults.

The TUIC test covers TCP and both UDP relay modes in each direction, including overlapping associations and 4 KiB datagrams. The Hysteria 2 test covers TCP and UDP with Salamander enabled in both directions. Run only the TUIC cases with `cargo xtask test-compat tuic`.

The Hysteria 2 CLI test checks the Initial datagram sent when `disable_chrome_parrot` is omitted or set to either Boolean value. The uTLS tests cover authenticated handshakes for the stream TLS presets and check the default and Firefox presets through a Trojan outbound.

The Shadowsocks cases cover TCP and native UDP with each AEAD and Shadowsocks 2022 method and `none`, classic and SIP023 multi-user authentication, SIP023 relay chains, the SIP003 V2Ray QUIC carrier, UDP-over-TCP v1 and v2, and h2mux, smux, and yamux. Run them with `cargo xtask test-compat shadowsocks_`.

Mihomo serves the eight legacy stream ciphers over TCP and native UDP, plus simple-obfs HTTP and TLS over TCP and UDP-over-TCP. The standalone V2Ray plugin serves WebSocket, WebSocket with VMess mux, and WebSocket over TLS. Each variant carries TCP and UDP-over-TCP.

The three tools can be overridden with `SING_BOX_BIN`, `MIHOMO_BIN`, and `V2RAY_PLUGIN_BIN`. The legacy and simple-obfs tests also accept `SHADOWSOCKS_RUST_SERVER_BIN` and `SIMPLE_OBFS_SERVER_BIN` respectively. An `ssserver` override must enable the legacy stream ciphers.

The TLS certificates and leaf private keys in `crates/cheese-box/tests/support/tls/` are public test fixtures for local servers.

## CI release builds

CI builds `cheese-box` with Cargo's release profile and uploads `cheese-box-<target>` to the workflow run's Artifacts section. Linux has GNU and static musl builds for AMD64 and ARM64. Both macOS targets build on Intel runners. The macOS ARM64 job cross-compiles and packages the executable, with workspace and compatibility test execution temporarily skipped. Windows has AMD64 and ARM64 builds. Each artifact includes the source for the checked-out commit and the license. The Linux and macOS bundles use a `.tar.gz` to preserve the executable bit. On Windows, run `cheese-box.exe` from the extracted artifact.

The artifact includes `cheese-cronet-source.tar.gz` and the matching SagerNet NaiveProxy source archive as `cheese-box-cronet-source.tar.gz`. CI downloads both from the same release that supplies the linked static library.

## Windows single-executable builds

The Windows AMD64 and ARM64 MSVC builds embed the official Wintun 0.14.1 DLL via `tun-rs`. To verify a build, copy only `cheese-box.exe` to a fresh directory and run a TUN configuration as Administrator. Check that the adapter appears and passes TCP and UDP traffic over a route through TUN.

The AMD64 build also embeds the signed WinDivert 2.2.2-A files. When the configuration includes a `bridge` outbound, Cheese installs them under `Cheese-WinDivert-2.2.2-A` in the system's Program Files directory. Verify bridge forwarding and repeat after restarting Cheese to check that it reuses the same files. The driver tests require the Windows kernel and run separately from loopback compatibility tests.

For release packaging, publish the third-party license notices and the matching WinDivert source alongside the AMD64 executable. Publish the Wintun notice alongside both executables. See the [driver records](../crates/cheese-tun/vendor/README.md).
