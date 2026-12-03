#!/bin/bash
#
# Cross-compile the NetBird client for the NanoKVM (linux/riscv64). NetBird
# publishes no riscv64 release, but its client is pure Go and builds with
# CGO_ENABLED=0. Runs on the host; needs git and Go.
#
# Produces, in $OUT_DIR (default: ./dist/netbird):
#   netbird_<version>_linux_riscv64.tar.gz         the client, as "netbird"
#   netbird_<version>_linux_riscv64.tar.gz.sha256  its SHA256 (hex)
#
# Install it from Settings > NetBird > Upload, or host the tarball and set in
# /etc/kvm/server.yaml:
#   netbird:
#     downloadUrl: https://example.com/netbird_<version>_linux_riscv64.tar.gz
#     sha256: <contents of the .sha256 file>
#
# Usage: scripts/build-netbird.sh [version]    (default: $NETBIRD_VERSION)

set -euo pipefail

NETBIRD_VERSION="${1:-${NETBIRD_VERSION:-v0.84.1}}"
NETBIRD_REPO="${NETBIRD_REPO:-https://github.com/netbirdio/netbird.git}"
OUT_DIR="${OUT_DIR:-$(pwd)/dist/netbird}"

if [[ ! "$NETBIRD_VERSION" =~ ^v[0-9]+\.[0-9]+\.[0-9]+$ ]]; then
    echo "[ERROR] version must look like v0.84.1, got '$NETBIRD_VERSION'" >&2
    exit 1
fi

for tool in git go tar; do
    command -v "$tool" >/dev/null || { echo "[ERROR] $tool not found" >&2; exit 1; }
done

if command -v sha256sum >/dev/null; then
    sha256() { sha256sum "$1" | cut -d' ' -f1; }
else
    sha256() { shasum -a 256 "$1" | cut -d' ' -f1; }
fi

work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT

echo "[INFO] fetching netbird $NETBIRD_VERSION"
git -c advice.detachedHead=false clone --quiet --depth 1 --branch "$NETBIRD_VERSION" \
    "$NETBIRD_REPO" "$work/src"

version="${NETBIRD_VERSION#v}"
commit="$(git -C "$work/src" rev-parse --short HEAD)"

echo "[INFO] building linux/riscv64 client ($commit)"
mkdir -p "$work/pkg"
(
    cd "$work/src"
    # -s -w drops symbols and DWARF: the binary lands on a device with a few
    # hundred MB of rootfs and is loaded into ~70 MB of free RAM.
    CGO_ENABLED=0 GOOS=linux GOARCH=riscv64 go build -trimpath \
        -ldflags "-s -w -X github.com/netbirdio/netbird/version.version=$version -X main.commit=$commit -X main.builtBy=nanokvm" \
        -o "$work/pkg/netbird" ./client
)

name="netbird_${version}_linux_riscv64.tar.gz"
mkdir -p "$OUT_DIR"
tar -C "$work/pkg" -czf "$OUT_DIR/$name" netbird
sha256 "$OUT_DIR/$name" > "$OUT_DIR/$name.sha256"

echo "[INFO] $OUT_DIR/$name ($(du -h "$OUT_DIR/$name" | cut -f1))"
echo "[INFO] sha256 $(cat "$OUT_DIR/$name.sha256")"
