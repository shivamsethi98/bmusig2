#!/usr/bin/env bash
# BMuSig2 live demo on the Linux workstation (prebuilt release binaries; paths are baked in at
# /home/quanta/ssd/code/bmusig2, so run there, not on the Mac).
set -uo pipefail
cd "${BM_REPO:-$(cd "$(dirname "$0")/.." && pwd)}"
step() { printf '\n\033[1m== %s ==\033[0m\n$ %s\n' "$1" "$2"; read -rp "(enter to run) " _; eval "$2"; }
step "Baseline BM_SB (Snowblind): fast issuance, verification grows with signers" "./target/release/e2e_snowblind 8 1"
step "BMuSig2 Option A (BabyJubJub + Groth16): 8 signers, one plain Schnorr signature" "./target/release/e2e_bjb 8 1"
step "BMuSig2 Option B (secp256k1 + Spartan, transparent setup) - slower, 3 signers" "./target/release/e2e_spartan 3 1"
echo -e "\nIf you rebuilt from source:  cargo build --release -p eval   (see README)"
