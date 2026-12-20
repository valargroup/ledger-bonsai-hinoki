#!/usr/bin/env bash
set -euo pipefail
cargo ledger build nanosplus -- --locked --ignore-rust-version
