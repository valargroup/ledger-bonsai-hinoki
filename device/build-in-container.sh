#!/usr/bin/env bash
set -euo pipefail
# Extract a private, checksum-verified copy. BLAKE3 checks the second part of
# a Rust target triple for Windows. Ledger names its target simply nanosplus.
archive=target/blake3.crate
echo "0aa83c34e62843d924f905e0f5c866eb1dd6545fc4d719e803d9ba6030371fce  $archive" | sha256sum -c -
tar xzf "$archive" -C /tmp
sed -i 's/let second_component = \&target_components()\[1\];/if target_components().len() < 2 { return false; }\n    \0/' /tmp/blake3-1.8.5/build.rs
mkdir -p /tmp/ledger-config
echo '[patch.crates-io]
blake3 = {path = "/tmp/blake3-1.8.5"}' > /tmp/ledger-config/patch.toml
cargo ledger build nanosplus -- --locked --ignore-rust-version --config /tmp/ledger-config/patch.toml
