#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/.."
revision=e55081f0b7f440b595fa4fb941e9f80a95caa171
dest=device/target/signer
mkdir -p "$dest" device/glyphs
for file in blake2.rs blake2s_rounds.S scheme.rs; do
    curl -fsSL --max-time 45 "https://raw.githubusercontent.com/valargroup/app-zcash/$revision/src/bonsai/$file" -o "$dest/$file"
done
(cd "$dest" && shasum -a 256 -c ../../signer.sha256)
curl -fsSL --max-time 45 https://static.crates.io/crates/blake3/blake3-1.8.5.crate -o device/target/blake3.crate
docker run --rm -v "$PWD/device":/app/device -v "$PWD/bonsai_link.rs":/app/bonsai_link.rs:ro \
    -w /app/device -v ledger-cargo-registry:/opt/.cargo/registry -v ledger-cargo-git:/opt/.cargo/git \
    "$(cat device/image.txt)" bash build-in-container.sh
