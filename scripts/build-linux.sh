#!/bin/sh
# Build the Linux x86_64 release binary and copy it to dist/.
# Usage: sh scripts/build-linux.sh             -> dist/rustunnel
#        sh scripts/build-linux.sh chrome-fp   -> dist/rustunnel-chrome-fp
set -e
export PATH="$HOME/.cargo/bin:$PATH"
ROOT=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
cd "$ROOT"
if [ "$1" = "chrome-fp" ]; then
    TARGET_DIR="${CARGO_TARGET_DIR:-/tmp/rustunnel-target-fp}"
    CARGO_TARGET_DIR="$TARGET_DIR" cargo build --release --features chrome-fp
    mkdir -p dist
    cp "$TARGET_DIR/release/rustunnel" dist/rustunnel-chrome-fp
    ls -la dist/rustunnel-chrome-fp
else
    TARGET_DIR="${CARGO_TARGET_DIR:-/tmp/rustunnel-target}"
    CARGO_TARGET_DIR="$TARGET_DIR" cargo build --release
    mkdir -p dist
    cp "$TARGET_DIR/release/rustunnel" dist/rustunnel
    ls -la dist/rustunnel
fi
