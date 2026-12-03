# Local rustls and Quinn forks

The root manifest resolves `rustls`, `quinn`, `quinn-proto`, and `quinn-udp` to source in this repository. The two upstream workspaces keep their own manifests, tests, and licenses. The cheese-box workspace selects the four crates through `[patch.crates-io]` so direct and transitive consumers use the same packages.

| Local workspace | Upstream source | Published crates used by cheese-box |
| --- | --- | --- |
| [`rustls`](rustls/) | [rustls/rustls at `f04804fa`](https://github.com/rustls/rustls/tree/f04804fa13341a9b1dc02b5d1dd8a746f2c4b7fb) | `rustls` 0.23.46 |
| [`quinn`](quinn/) | [quinn-rs/quinn at `8192ed39`](https://github.com/quinn-rs/quinn/tree/8192ed399a26a6e8f0aba43d10ec8badaa5b905e) | `quinn-proto` 0.11.19 and `quinn-udp` 0.5.16 |
| [`quinn/quinn`](quinn/quinn/) | [Published Quinn facade source at `eaec0db4`](https://github.com/quinn-rs/quinn/tree/eaec0db4bcb698f76df736d89938743c88a2ad5f/quinn) | `quinn` 0.11.12 |

The Quinn protocol and UDP releases came from a later commit than the facade release. The four facade source files that differ between those commits were taken from the published facade release to preserve the exact source cheese-box previously used.

The rustls fork includes ClientHello customization adapted from [shaped-rustls 0.23.4600](https://github.com/aimalygin/shaped-rustls/tree/474a31b7cb158a681970d048734abc7d7b4d1adc). The QUIC packet layout and stream TLS preset data are adapted from [xray-rust](https://github.com/aimalygin/xray-rust/tree/19145fb60105d99afa363a6e5012a63a156bd527). The upstream MIT, Apache-2.0, ISC, and MPL-2.0 license texts are included beside the corresponding code.
