#!/usr/bin/env bash
set -euo pipefail
here=$(cd "$(dirname "$0")" && pwd)
cd "${1:?pass the prepared W375 directory}"
export NOTE_COUNT=2 RAYON_NUM_THREADS=1 RUSTUP_TOOLCHAIN=stable
export CARGO_BUILD_JOBS=${CARGO_BUILD_JOBS:-4}
build_role() {
    local role=$1
    (
        cd "$role"
        cargo tree -p vizor_verify --locked --prefix none > ../"$role.deps"
        if grep -qi blake3 ../"$role.deps";then
            echo "Unexpected BLAKE3 dependency in $role" >&2
            exit 1
        fi
        cargo check -p vizor_verify --locked --release --bin vizor_verify
        cargo build -p vizor_verify --locked --release --bin vizor_verify
        cp target/release/vizor_verify "../$role-test"
    )
}
build_role generator
./generator-test
shasum -a 256 -c "$here/digest.sha256"
cc -O2 "$here/encode.c" -o encode
rustc --edition 2021 -O "$here/verify_transform.rs" -o verify_transform
zstd -qd -c key2-12.bin >raw2
./encode 8 <raw2 >lanes2
./verify_transform 2
zstd -q -c -18 --long=25 lanes2 >Keys/key2-20.bin
python3 "$here/pins.py"
for role in iosmobile desk metered;do
    build_role "$role"
done
