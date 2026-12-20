#!/usr/bin/env bash
set -euo pipefail
here=$(cd "$(dirname "$0")" && pwd)
if [[ $# != 1 || -e "$1" ]];then
    echo "Pass a new directory for the Nano S Plus app." >&2
    exit 2
fi
cp -R "$here" "$1"
cd "$1"
revision=e55081f0b7f440b595fa4fb941e9f80a95caa171
mkdir -p target/signer glyphs
for source in blake2.rs blake2s_rounds.S scheme.rs;do
    curl -fsSL --max-time 45 "https://raw.githubusercontent.com/valargroup/app-zcash/$revision/src/bonsai/$source" -o "target/signer/$source"
done
(cd target/signer && shasum -a 256 -c ../../signer.sha256 && patch -s -p1 < ../../signer.patch)
docker run --rm -v "$PWD":/app/device -w /app/device \
    -v ledger-cargo-registry:/opt/.cargo/registry -v ledger-cargo-git:/opt/.cargo/git \
    "$(cat image.txt)" bash build-in-container.sh
