# Cronet prebuilt smoke test

This standalone workspace exercises the `cheese-naive` consumer API against
the static Cronet library downloaded from GitHub Releases. It opens authenticated
HTTP/2 and HTTP/3 CONNECT tunnels over caller-supplied loopback sockets and
verifies a payload round trip after the client half-closes the tunnel.

The test uses `cheese-naive` from crates.io with the `download-binaries`
feature. The lockfile selects version `0.1.1` and its `v154.0.8037.49-1`
native release.

Run from this directory with a fresh Cronet cache to exercise the download.

```sh
env -u CHEESE_CRONET_LIB_DIR CHEESE_CRONET_CACHE_DIR="$(mktemp -d)" cargo test --locked
```

Windows MSVC builds require `-C target-feature=+crt-static`.
