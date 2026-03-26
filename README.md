## Schemes

| Scheme                      | Curve       | Proof System | On-chain Verification       | Nonce Variants |
| --------------------------- | ----------- | ------------ | --------------------------- | -------------- |
| **BM_SB (Snowblind)** | secp256k1   | None         | O(n) - ecrecover per signer | 2              |
| **BMuSig2 (Spartan)** | secp256k1   | Spartan NIZK | O(1) - constant             | 2 or 4         |
| **BMuSig2 (BJB)**     | Baby Jubjub | Groth16      | O(1) - constant             | 2 or 4         |

Both BMuSig2 schemes support a **4-nonce variant** (selectable at runtime via CLI) for stronger concurrent security. The 4-nonce variant computes `b = H_non(X, R1, R2, R3, R4, m)` and `R = R1 + b*R2 + b^2*R3 + b^3*R4`, compared to the 2-nonce default `b = H_non(X, R1, R2, m)` and `R = R1 + b*R2`. Default is always 2 nonces; existing behavior is fully preserved.

## Requirements

### Rust

```bash
# Install Cargo/Rust (if you don't already have it)
curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs | sh
source "$HOME/.cargo/env"

# Requires Rust 1.88 (in case want to change to wasmer, default is wasmtime for witness generation in spartan)
rustup install 1.88
rustup default 1.88
# Or use the rust-toolchain file (automatic)
```

### Circom (for BMuSig2)

```bash
# Standard circom (for BJB/BN254 circuits)
git clone https://github.com/iden3/circom
cd circom && cargo install --path circom

# circom-secq (for secp256k1/Spartan circuits)
git clone https://github.com/DanTehrani/circom-secq
cd circom-secq && cargo build --release
sudo cp target/release/circom /usr/local/bin/circom-secq


design and inspiration adapted from (https://github.com/mottla/Blind-Schnorr-Signatures)
```

### Foundry (for Solidity contracts)

```bash
curl -L https://foundry.paradigm.xyz | bash
foundryup
```

## Setup

### 1. Install circomlib

```bash
cd circom_circuits
git clone https://github.com/iden3/circomlib.git

# Copy secq256k1 Poseidon files into circomlib (used by Spartan/secp256k1 circuits)
cp -f poseidon_secq.circom poseidon_constants_secq.circom circomlib/circuits/

cd ..
```

### 2. Compile Circom circuits

```bash
# These commands compile circuits into the exact `circom_circuits/**/build/` paths
# that the Rust code expects (see `schemes/*/nizk.rs`).

# --- 2-nonce circuits (required) ---

# BMuSig2 BJB (Baby Jubjub - BN254 field)
mkdir -p circom_circuits/BMuSig2_bjb/build
circom circom_circuits/BMuSig2_bjb/bmusig2_bjb.circom \
	--r1cs --wasm --sym \
	-o circom_circuits/BMuSig2_bjb/build \
	-l circom_circuits

# BMuSig2 Spartan (secp256k1 scalar field / secq256k1) - requires circom-secq
mkdir -p circom_circuits/BMuSig2_secp256k1/build
circom-secq --prime secq256k1 circom_circuits/BMuSig2_secp256k1/bmusig2_secp256k1.circom \
	--r1cs --wasm --sym \
	-o circom_circuits/BMuSig2_secp256k1/build \
	-l circom_circuits

# --- 4-nonce circuits (optional, needed only for --nonces 4) ---

mkdir -p circom_circuits/BMuSig2_bjb/build_4nonce
circom circom_circuits/BMuSig2_bjb/bmusig2_bjb_4nonce.circom \
	--r1cs --wasm --sym \
	-o circom_circuits/BMuSig2_bjb/build_4nonce \
	-l circom_circuits

mkdir -p circom_circuits/BMuSig2_secp256k1/build_4nonce
circom-secq --prime secq256k1 circom_circuits/BMuSig2_secp256k1/bmusig2_secp256k1_4nonce.circom \
	--r1cs --wasm --sym \
	-o circom_circuits/BMuSig2_secp256k1/build_4nonce \
	-l circom_circuits
```

### 3. Build Rust workspace

```bash
cargo build --release
```

### 4. Build Solidity contracts

```bash
cd contracts
forge install
forge build
cd ..
```

## Running Benchmarks

Benchmark note: the earlier reported timing numbers in this project were collected from unoptimized Rust binaries using Cargo's default debug profile, i.e. `cargo run` without `--release`. This matters a lot for Spartan in particular: `--release` enables LLVM optimizations and can reduce proof generation time by roughly an order of magnitude versus debug mode. For consistency with previously reported results, use debug mode for all schemes when reproducing those numbers; use `--release` only when measuring optimized implementation performance.

### End-to-End Tests

Paper-consistent / unoptimized timings (debug profile):

```bash
# Snowblind (BM_SB) - n signers, t trials
cargo run --bin e2e_snowblind -- <signers> <trials>

# BMuSig2 Spartan - n signers, t trials, optional nonce count (2 or 4, default 2)
cargo run --bin e2e_spartan -- <signers> <trials> [nonces]

# BMuSig2 BJB (Groth16) - n signers, t trials, optional nonce count (2 or 4, default 2)
cargo run --bin e2e_bjb -- <signers> <trials> [nonces]
```

Optimized timings (release profile):

```bash
# Snowblind (BM_SB) - n signers, t trials
cargo run --bin e2e_snowblind --release -- <signers> <trials>

# BMuSig2 Spartan - n signers, t trials, optional nonce count (2 or 4, default 2)
cargo run --bin e2e_spartan --release -- <signers> <trials> [nonces]

# BMuSig2 BJB (Groth16) - n signers, t trials, optional nonce count (2 or 4, default 2)
cargo run --bin e2e_bjb --release -- <signers> <trials> [nonces]
```

### Example

Debug-profile examples matching the earlier reported timing methodology:

```bash
# 10 signers, 3 trials (2-nonce default)
cargo run --bin e2e_snowblind -- 10 3
cargo run --bin e2e_spartan -- 10 3
cargo run --bin e2e_bjb -- 10 3

# 3 signers, 1 trial, 4-nonce variant
cargo run --bin e2e_spartan -- 3 1 4
cargo run --bin e2e_bjb -- 3 1 4
```

Optimized examples:

```bash
# 10 signers, 3 trials (2-nonce default)
cargo run --bin e2e_snowblind --release -- 10 3
cargo run --bin e2e_spartan --release -- 10 3
cargo run --bin e2e_bjb --release -- 10 3

# 3 signers, 1 trial, 4-nonce variant
cargo run --bin e2e_spartan --release -- 3 1 4
cargo run --bin e2e_bjb --release -- 3 1 4
```

## Project Structure

```
├── schemes/
│   ├── bm_sb/          # BM_SB (Snowblind) implementation
│   ├── bmusig_spartan/ # BMuSig2 with Spartan NIZK (secp256k1)
│   └── bjb_bmusig2/    # BMuSig2 with Groth16 (Baby Jubjub)
├── contracts/          # Solidity verifiers
│   └── src/
│       ├── SnowblindVerifier.sol
│       └── BMuSig2Verifier.sol
├── eval/
│   └── src/bin/        # E2E benchmarks
├── circom_circuits/    # Circom circuit definitions
│   ├── BMuSig2_secp256k1/  # 2-nonce + 4-nonce secp256k1 circuits
│   ├── BMuSig2_bjb/        # 2-nonce + 4-nonce BJB circuits
│   ├── secp256k1/          # Shared EC arithmetic templates (add, double, mul)
│   └── circomlib/          # (clone here)
├── spartan-ecdsa/      # Spartan prover/verifier (cloned from https://github.com/personaelabs/spartan-ecdsa; used locally with minor compatibility changes for our scheme)
└── common/             # Shared traits
```
