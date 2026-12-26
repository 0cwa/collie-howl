#!/usr/bin/env bash
set -euo pipefail
export LC_ALL=C
umask 022
if [[ $# != 4 ]]; then
    echo "Usage: $0 amd64|arm64 VERSION BINARY OUTPUT_DIR" >&2
    exit 2
fi
arch=$1
version=$2
binary=$(realpath "$3")
mkdir -p "$4"
out=$(realpath "$4")
cd "$(dirname "$0")/../.."

case "$arch:$(uname -m)" in
    amd64:x86_64) machine='Advanced Micro Devices X86-64' ;;
    arm64:aarch64) machine=AArch64 ;;
    *) echo "Need a native Linux runner for $arch" >&2; exit 2 ;;
esac
[[ $(uname -s) == Linux && $version =~ ^[a-zA-Z0-9][a-zA-Z0-9._-]{0,127}$ ]]
[[ -x $binary && -f $binary ]]
readelf -h "$binary" | grep -E "Machine: +$machine$"
bundle="collie-howl-$version-linux-$arch"
work=$(mktemp -d "$out/.package.XXXXXXXX")
trap 'rm -rf "$work"' EXIT
mkdir "$work/$bundle"
install -m 0755 "$binary" "$work/$bundle/collie-howl"
install -m 0644 LICENSE INSTALL.md collie-howl{,-init}.service "$work/$bundle/"
epoch=$(git --no-pager show -s --format=%ct HEAD)
tar --sort=name --format=gnu --mtime="@$epoch" --owner=0 --group=0 --numeric-owner \
    -C "$work" -cf - "$bundle" | gzip -n > "$work/$bundle.tar.gz"
mkdir "$work/check"
tar -xzf "$work/$bundle.tar.gz" -C "$work/check"
HOWL_CONFORMANCE_TMP="$work" sh conformance/run.sh "$work/check/$bundle/collie-howl"
mv "$work/$bundle.tar.gz" "$out/"
cd "$out"
sha256sum "$bundle.tar.gz" > "$bundle.tar.gz.sha256"
