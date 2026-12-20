#!/bin/bash
# Run from a prepared directory with a fresh output location.
set -euo pipefail
here=$(cd "$(dirname "$0")" && pwd)
if [[ $# -lt 2 || ! -d "$1/orchard" || -e "$2" ]]; then
    echo "Usage: bash run.sh PREPARED_DIRECTORY NEW_RESULTS_DIRECTORY [variant ...]" >&2
    exit 2
fi
source_root=$(cd "$1" && pwd)
mkdir -p "$2"
samples=$(cd "$2" && pwd)
shift 2
if (($# == 0)); then set -- base arx-base-fold; fi
export RUSTUP_TOOLCHAIN=stable CARGO_BUILD_JOBS=5 CARGO_PROFILE_RELEASE_DEBUG=1
export NOTE_COUNT=2 RUST_MIN_STACK=33554432 RAYON_NUM_THREADS=1
export PYTHONDONTWRITEBYTECODE=1 DIGIT_SHORT=1 PAIRS=5
cd "$source_root/orchard"
measure() (
    unset FAST PASSES FOLD_RECOVERY NO_WORD FOLD_XOR SIZE_ONLY WIDE_OPENING CONTROL STAGES
    export MODE=base
    case "$1" in
        base|repeat-base) ;;
        control23|control24) export CONTROL=${1#control} ;;
        fast-only) export FAST=1 ;;
        reuse-fold) export FOLD_RECOVERY=1 FOLD_XOR=1 ;;
        fast-base-fold) export FAST=1 FOLD_XOR=1 ;;
        arx-base-fold|repeat-arx-base-fold) export FAST=1 FOLD_XOR=1 FOLD_RECOVERY=1 ;;
        csa-min-fold) export NO_WORD=1 MODE=csa FOLD_XOR=1 ;;
        inline-csa-min-fold) export NO_WORD=1 MODE=csa FOLD_XOR=1 FAST=1 PASSES=2 ;;
        arx-csa-min-fold|arx-ripple-min-fold)
            kind=${1#arx-}
            export MODE=${kind%%-*} FOLD_XOR=1 FOLD_RECOVERY=1 FAST=1 PASSES=4 NO_WORD=1 ;;
        *) echo "Unknown variant $1" >&2; exit 2 ;;
    esac
    cargo test -p orchard --release --locked --no-default-features --features recovery-circuit --lib \
        circuit::recovery::proof::joined::compare_derived -- --exact --ignored --nocapture --test-threads=1 \
        2>&1 | tee "$samples/$1.log"
)
for variant in "$@"; do measure "$variant"; done
perl "$here/summarize.pl" "$samples" "$@" > "$samples/summary.csv"
cat "$samples/summary.csv"
