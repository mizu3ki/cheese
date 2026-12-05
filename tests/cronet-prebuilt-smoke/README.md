# Cronet prebuilt smoke test

This standalone workspace exercises the `cheese-naive` consumer API against
the static Cronet library downloaded from GitHub Releases. It opens authenticated
HTTP/2 and HTTP/3 CONNECT tunnels over caller-supplied loopback sockets and
verifies a payload round trip after the client half-closes the tunnel.

The test uses `cheese-naive` from crates.io with its default features.
The lockfile selects version `0.1.4`, which enables `download-binaries`
and pins the native release `v154.0.8037.49-3`.

Run from this directory with a fresh Cronet cache to exercise the download.

```sh
env -u CHEESE_CRONET_LIB_DIR CHEESE_CRONET_CACHE_DIR="$(mktemp -d)" cargo test --locked
```

Windows MSVC builds require `-C target-feature=+crt-static`.
