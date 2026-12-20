#!/usr/bin/env bash
# Each patch describes the next build role relative to the previous one.
set -euo pipefail
here=$(cd "$(dirname "$0")" && pwd)
if [[ $# != 1 || -e "$1" ]];then
    echo "Pass a new directory for the W375 sources and results." >&2
    exit 2
fi
mkdir -p "$1"
cd "$1"
mkdir Keys host-cache results
bash "$here/../../integrated/prepare.sh" generator
mkdir -p generator/src
previous=generator
for role in generator iosmobile desk metered;do
    if [[ $role != generator ]];then
        cp -R "$previous" "$role"
    fi
    (cd "$role" && patch -s -p1 < "$here/$role.patch")
    previous=$role
done
# Only the mobile target exports a shared library.
for role in generator desk metered;do
    sed '/^\[lib\]$/d; /^crate-type = /d' "$role/Cargo.toml" > "$role/bin.toml"
    mv "$role/bin.toml" "$role/Cargo.toml"
done
