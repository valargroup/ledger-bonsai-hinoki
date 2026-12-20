#!/bin/bash
# Build an isolated copy, leaving existing checkouts and raw samples alone.
set -euo pipefail
here=$(cd "$(dirname "$0")" && pwd)
if [[ $# != 1 || -e $1 ]]; then
    echo "Pass a new directory for the benchmark sources." >&2
    exit 2
fi
mkdir -p "$1"
cd "$1"
fetch() {
    local project=$1 revision=$2 digest=$3 name=${1##*/}
    curl -fLsS --max-time 120 "https://codeload.github.com/$project/tar.gz/$revision" -o "$name.tar.gz"
    printf '%s  %s.tar.gz\n' "$digest" "$name" | shasum -a 256 -c -
    mkdir "$name"
    tar -xzf "$name.tar.gz" --strip-components=1 -C "$name"
}
fetch valargroup/orchard d9b9081e2aef89c80a8e8299e90c1cbd85c8e988 972d3c60f1943580bf2bed757ceaa850fc0178963ea5e65b66d4f6cdc3e59075
fetch zcash/halo2 05349366226b02caa462b019ce924d10474a7646 c3823bdccf9a91f40f02dd34dfbe935a0abc66d1d47f25bafbf4451a497f0f01
for change in baseline optimizations; do
    patch -s -p1 < "$here/$change.patch"
done
cp -R "$here/overlay/." .
