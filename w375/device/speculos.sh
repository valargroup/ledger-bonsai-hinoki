#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")"
exec docker run --rm --name vizor-lab-w375-416 -p 127.0.0.1:10983:9999 -p 127.0.0.1:10984:5000 \
  -v "$PWD":/app/device:ro -w /app/device "$(cat image.txt)" \
  speculos --model nanosp --display headless --apdu-port 9999 --api-port 5000 \
    target/nanosplus/release/bonsai-375
