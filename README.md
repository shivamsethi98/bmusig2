## Schemes

| Scheme                      | Curve       | Proof System | On-chain Verification       |
| --------------------------- | ----------- | ------------ | --------------------------- |
| **BM_SB (Snowblind)** | secp256k1   | None         | O(n) - ecrecover per signer |
| **BMuSig2 (Spartan)** | secp256k1   | Spartan NIZK | O(1) - constant             |
| **BMuSig2 (BJB)**     | Baby Jubjub | Groth16      | O(1) - constant             |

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


design and inspiration adapted from [text](https://github.com/mottla/Blind-Schnorr-Signatures)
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

### End-to-End Tests

```bash
# Snowblind (BM_SB) - n signers, t trials
cargo run --bin e2e_snowblind --release -- <signers> <trials>

# BMuSig2 Spartan - n signers, t trials
cargo run --bin e2e_spartan --release -- <signers> <trials>

# BMuSig2 BJB (Groth16) - n signers, t trials
cargo run --bin e2e_bjb --release -- <signers> <trials>
```

### Example

```bash
# 10 signers, 3 trials
cargo run --bin e2e_snowblind --release -- 10 3
cargo run --bin e2e_spartan --release -- 10 3
cargo run --bin e2e_bjb --release -- 10 3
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
│   ├── BMuSig2_secp256k1/
│   ├── BMuSig2_bjb/
│   └── circomlib/      # (clone here)
├── spartan-ecdsa/      # Spartan prover/verifier(cloned from https://github.com/personaelabs/spartan-ecdsa; used locally with minor compatibility changes for our scheme)
└── common/             # Shared traits
```