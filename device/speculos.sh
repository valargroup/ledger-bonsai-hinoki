#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/.."
image=$(cat device/image.txt)
exec docker run --rm --name bonsai-review-speculos -p 127.0.0.1:10039:9999 \
    -v "$PWD/device":/app/device:ro -w /app/device "$image" \
    speculos --model nanosp --display headless --apdu-port 9999 --api-port 5000 \
    target/nanosplus/release/bonsai-bench
