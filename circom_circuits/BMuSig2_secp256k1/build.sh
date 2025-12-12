#!/usr/bin/env bash
set -euo pipefail

CIRCUIT_DIR="$(cd "$(dirname "$0")" && pwd)"
BUILD_DIR="$CIRCUIT_DIR/build"

mkdir -p "$BUILD_DIR"

echo "=== Building BMuSig2 (secp256k1 / secq256k1) circuit ==="
echo "Circuit dir: $CIRCUIT_DIR"
echo "Build dir:   $BUILD_DIR"

action() { command -v "$1" >/dev/null 2>&1 || { echo "Missing dependency: $1" >&2; exit 1; }; }
action circom-secq

circom-secq --prime secq256k1 "$CIRCUIT_DIR/bmusig2_secp256k1.circom" \
  --r1cs \
  --wasm \
  --sym \
  -o "$BUILD_DIR" \
  -l "$CIRCUIT_DIR/.."

echo "=== Done ==="
echo "Generated:"
ls -la "$BUILD_DIR"
