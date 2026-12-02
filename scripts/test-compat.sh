#!/bin/sh
set -eu

version=1.14.6
binary=${SING_BOX_BIN:-}

if [ -z "$binary" ]; then
    case "$(uname -s):$(uname -m)" in
        Darwin:arm64)
            platform=darwin-arm64
            sha256=86846438c4e4f1ae15dacf3567fe8cedbc33381162d0a474d921755683aa8174 ;;
        Darwin:x86_64)
            platform=darwin-amd64
            sha256=7613bc6d825c402a56fcce8ea00ac3abd31aacfaf85980c071a990e26f6d9c79 ;;
        Linux:x86_64)
            platform=linux-amd64
            sha256=273e16c1c7881bee94d71e2e38f5bbb5e14971995fd8dd4e145394bf6d23311b ;;
        Linux:aarch64 | Linux:arm64)
            platform=linux-arm64
            sha256=7c38264607307de3d2d715f231833b329d84720da4cfd820400ff7ec7ca0d5ea ;;
        *) printf 'No pinned sing-box asset for this platform. Set SING_BOX_BIN.\n' >&2; exit 1 ;;
    esac

    asset="sing-box-$version-$platform"
    cache="$PWD/target/test-compat/$asset"
    binary="$cache/sing-box"
    if [ ! -x "$binary" ]; then
        mkdir -p "$cache"
        scratch=$(mktemp -d "$cache/.download.XXXXXX")
        trap 'rm -rf "$scratch"' 0
        trap 'exit 1' HUP INT TERM
        archive="$scratch/$asset.tar.gz"
        printf 'Downloading %s from GitHub Releases\n' "$asset" >&2
        curl --proto '=https' --proto-redir '=https' --fail --silent --show-error --location \
            --connect-timeout 10 --max-time 120 --retry 2 --output "$archive" \
            "https://github.com/SagerNet/sing-box/releases/download/v$version/$asset.tar.gz"
        if command -v sha256sum >/dev/null 2>&1; then
            digest=$(sha256sum < "$archive")
        else
            digest=$(shasum -a 256 < "$archive")
        fi
        if [ "${digest%% *}" != "$sha256" ]; then
            printf 'SHA-256 mismatch for %s\n' "$asset" >&2
            exit 1
        fi
        tar -xOzf "$archive" "$asset/sing-box" > "$scratch/sing-box"
        chmod +x "$scratch/sing-box"
        mv -f "$scratch/sing-box" "$binary"
    fi
fi

case "$binary" in /*) ;; *) binary="$PWD/$binary" ;; esac
if [ ! -x "$binary" ]; then
    printf 'SING_BOX_BIN is not executable: %s\n' "$binary" >&2
    exit 1
fi
if ! reported=$("$binary" version); then
    printf 'Could not query the sing-box version at %s\n' "$binary" >&2
    exit 1
fi
first_line=$(printf '%s\n' "$reported" | sed -n '1p')
if [ "$first_line" != "sing-box version $version" ]; then
    printf 'Expected sing-box %s at %s, got: %s\n' "$version" "$binary" "$first_line" >&2
    exit 1
fi
printf 'Reference binary: %s (%s)\n' "$binary" "$first_line"
SING_BOX_BIN="$binary" cargo test --locked -p cheese-box --features sing-box-compat --test sing_box_compat "$@"
