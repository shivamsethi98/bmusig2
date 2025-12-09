# blindSchnorrMultiSigner

**Blind Multi-Signature Schemes with On-Chain Verification**

Implementation of blind Schnorr multi-signatures with optimized on-chain verification using the `ecrecover` precompile trick for massive gas savings.

## Schemes

| Scheme | Curve | NIZK System | Field | On-Chain Verify Gas | Status |
|--------|-------|-------------|-------|---------------------|--------|
| **Snowblind** | secp256k1 | None (Schnorr) | - | ~143K (optimized) | ✅ Working |
| **BMuSig2-Spartan** | secp256k1 | Spartan NIZK | secq256k1 | ~256K (optimized) | ✅ Working |
| **BMuSig2-BJB** | Baby Jubjub | Groth16 | BN254 | TBD | 🔧 In Progress |

## Project Structure

```
blindSchnorrMultiSigner/
├── schemes/
│   ├── bm_sb/              # Snowblind (Blind Schnorr on secp256k1)
│   ├── bmusig_spartan/     # BMuSig2 with Spartan NIZK (secp256k1)
│   └── bjb_bmusig2/        # BMuSig2 with Groth16 (Baby Jubjub)
├── circom_circuits/        # Circom circuit definitions
│   ├── BMuSig2_secp256k1/  # For Spartan variant (secq256k1 field)
│   ├── BMuSig2_bjb/        # For Groth16 variant (BN254 field)
│   ├── secp256k1/          # Curve arithmetic circuits
│   └── circomlib/          # Standard library (cloned from iden3/circomlib)
├── spartan-ecdsa/          # Local fork of spartan-ecdsa (integrated)
├── contracts/              # Solidity verifiers
├── eval/                   # E2E tests and benchmarks
├── scripts/                # Setup and build scripts
└── common/                 # Shared crypto utilities
```

## Quick Start

### Prerequisites

- **Rust 1.88** (specified in `rust-toolchain` - max version compatible with wasmer)
- **Git** for cloning repositories
- **Foundry** for Solidity testing (`forge`, `anvil`)

**Circom Compilers** (two different compilers required):

| Compiler | Version | Use Case | Field |
|----------|---------|----------|-------|
| `circom` | 2.1.2+ | BJB/BN254 circuits | BN254 scalar field |
| `circom-secq` | 2.1.2 | secp256k1 circuits | secq256k1 field |

### Installing Circom Compilers

```bash
# 1. Install standard circom (for BJB/BN254 circuits)
git clone https://github.com/iden3/circom.git
cd circom
cargo build --release
cargo install --path circom
cd ..

# 2. Install circom-secq (for secp256k1/secq256k1 circuits)
git clone https://github.com/personaelabs/circom-secq.git
cd circom-secq
cargo build --release
sudo cp target/release/circom /usr/local/bin/circom-secq
cd ..

# Verify both are installed
circom --version        # Should show 2.1.2+ (standard)
circom-secq --version   # Should show 2.1.2 (secq fork)
```

### Setup

```bash
# Clone the repository
git clone https://github.com/shivamsethi98/blindSchnorrMultiSigner.git
cd blindSchnorrMultiSigner

# Run setup script (clones circomlib, compiles circuits, builds Rust)
./scripts/setup_circom.sh

# Or with force recompile
./scripts/setup_circom.sh --force
```

### Manual Circuit Compilation

If you prefer to compile circuits manually:

```bash
# BMuSig2 secp256k1 circuit (requires circom-secq for secq256k1 field)
cd circom_circuits/BMuSig2_secp256k1
circom-secq bmusig2_secp256k1.circom --r1cs --wasm --sym -o build/ -l ..
cd ../..

# BMuSig2 BJB circuit (uses standard circom for BN254 field)
cd circom_circuits/BMuSig2_bjb
circom bmusig2_bjb.circom --r1cs --wasm --sym -o build/ -l ..
cd ../..
```

### Run E2E Tests

```bash
# Snowblind (no circuit compilation needed - pure Schnorr)
cargo run --bin snowblind_e2e --release
cargo run --bin snowblind_optimized_e2e --release

# BMuSig2 Spartan (requires compiled secp256k1 circuit)
cargo run --bin bmusig2_e2e --release
cargo run --bin bmusig2_optimized_e2e --release
```

## Why Two Circom Compilers?

The BMuSig2-Spartan scheme uses **secq256k1** as the constraint field (the scalar field of secp256k1), which enables efficient ECDSA verification inside circuits. Standard circom only supports BN254's scalar field.

| Circuit | Compiler | Constraint Field | Why |
|---------|----------|------------------|-----|
| `bmusig2_secp256k1.circom` | `circom-secq` | secq256k1 | Native secp256k1 arithmetic |
| `bmusig2_bjb.circom` | `circom` | BN254 | Standard Groth16 with Baby Jubjub |

## Gas Optimization

The optimized verifiers use the `ecrecover` precompile for scalar multiplication, achieving:

- **Snowblind**: 2.26M → 143K gas (**93% reduction**)
- **BMuSig2-Spartan**: 1.02M → 256K gas (**74% reduction**)

See [contracts/GAS_OPTIMIZATION.md](contracts/GAS_OPTIMIZATION.md) for details.

## Dependencies

### Rust (Workspace)

All Arkworks dependencies unified at **v0.5.0**:

```toml
ark-secp256k1 = "0.5.0"
ark-bn254 = "0.5.0"
ark-ed-on-bn254 = "0.5.0"
ark-groth16 = "0.5.0"
ark-circom = "0.5.0"
# ... see Cargo.toml for full list
```

### Circom Libraries

- `circomlib` - Standard circuits (poseidon, babyjub, bitify, etc.)
- `poseidon_secq.circom` - Poseidon hash for secq256k1 field
- Custom secp256k1 arithmetic circuits (add, double, mul)

## Architecture

### Snowblind (bm_sb)

Standard blind Schnorr signatures on secp256k1:
1. Signer generates nonce `R = r*G`
2. User blinds: `R' = R + α*G + β*X`, `c' = H(R', m) + β`
3. Signer computes: `s' = r + c'*x`
4. User unblinds: `s = s' + α`
5. Verify: `s*G == R' + c*X`

### BMuSig2 (bmusig_spartan, bjb_bmusig2)

MuSig2-style multi-signatures with blind issuance:
1. Multi-signer key aggregation: `X_agg = Σ μ_i * X_i`
2. Two-round nonce aggregation
3. NIZK proof of correct signature structure
4. On-chain verification with ecrecover optimization

## Troubleshooting

### "pragma version not supported"

Make sure you're using the correct compiler:
- `bmusig2_bjb.circom` → use `circom` (standard)
- `bmusig2_secp256k1.circom` → use `circom-secq`

### "circom-secq not found"

Install from the personaelabs fork:
```bash
git clone https://github.com/personaelabs/circom-secq.git
cd circom-secq && cargo build --release
sudo cp target/release/circom /usr/local/bin/circom-secq
```

### rust-analyzer version mismatch

The project uses Rust 1.88 (max version compatible with wasmer). If rust-analyzer complains, you can ignore the warning or configure rust-analyzer to use a different toolchain for analysis only.

## Papers

- **Blind Schnorr Signatures**: [AsiaCCS 2025](BlindMusig2__AsiaCCS_2025.pdf)
- **Concurrent Blind Signatures**: [EPRINT 2024/1406](2024-1406-1.pdf)

## License

MIT

## Acknowledgments

- [spartan-ecdsa](https://github.com/personaelabs/spartan-ecdsa) by Personae Labs
- [circom-secq](https://github.com/personaelabs/circom-secq) by Personae Labs
- [circomlib](https://github.com/iden3/circomlib) by iden3
- [ark-circom](https://github.com/arkworks-rs/circom-compat) by Arkworks
