# Blind Multi-Signature Benchmark Suite

A comprehensive benchmarking framework for comparing blind multi-signature schemes: **BMuSig2** (from the Snowblind paper) and **BM_SB** (Snowblind's base scheme).

## 🏗️ Architecture Overview

```
┌─────────────────────────────────────────────────────────────────────┐
│                        Blind Multi-Signatures                        │
├─────────────────────────────────────────┬───────────────────────────┤
│              BMuSig2                    │         Snowblind         │
│   (MuSig2 + NIZK Blinding)              │    (Pedersen + DL Proofs) │
├─────────────────────────────────────────┼───────────────────────────┤
│ • Off-chain: ~2s/signer (ZK proofs)     │ • Off-chain: ~1ms/signer  │
│ • On-chain:  O(1) ~6,000 gas            │ • On-chain:  O(n) linear  │
│ • Signature: 65 bytes (constant)        │ • Signature: 65 bytes     │
└─────────────────────────────────────────┴───────────────────────────┘
```

## 📦 Project Structure

```
blindSchnorrMultiSigner/
├── common/              # Shared traits and utilities
├── schemes/
│   ├── concurrent_schnorr/   # BMuSig2 implementation
│   │   ├── nizk.rs           # Spartan NIZK proving (secq256k1)
│   │   ├── witness.rs        # WASM witness calculator (wasmtime)
│   │   └── protocol.rs       # Full protocol implementation
│   └── bm_sb/                # Snowblind (BM_SB) implementation
├── harness/             # Benchmark runner
├── contracts/           # Solidity on-chain verifiers
│   ├── src/
│   │   ├── SchnorrVerifierReal.sol   # O(1) verifier
│   │   └── SnowblindVerifier.sol     # O(n) verifier
│   └── test/
│       └── BlindSignatureGasBench.t.sol
└── Blind-Schnorr-Signatures/   # Circom circuits
    └── BMuSig2/
        ├── bmusig2_simple.circom
        └── build/              # Compiled circuits
```

## 🚀 Quick Start

### Prerequisites

```bash
# Rust toolchain
curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs | sh

# Foundry (for Solidity tests)
curl -L https://foundry.paradigm.xyz | bash
foundryup

# circom-secq (for circuit compilation - optional)
# The compiled circuits are already included in the repo
```

### Build

```bash
# Build Rust binaries
cargo build --release

# Build Solidity contracts
cd contracts && forge build
```

### Run Benchmarks

```bash
# Single scheme benchmark
./target/release/harness --scheme bmusig2 --signers 3
./target/release/harness --scheme snowblind --signers 3

# Verification timing (prove vs verify)
./target/release/harness --scheme bmusig2 --signers 1 --verify-bench

# Multi-signer scaling
./target/release/harness --scheme snowblind --signers 1 --scaling
./target/release/harness --scheme bmusig2 --signers 1 --scaling

# Scheme comparison
./target/release/harness --scheme bmusig2 --signers 1 --compare

# On-chain gas benchmark
cd contracts && forge test --match-contract BlindSignatureGasBenchmark -vvv
```

## 📊 Benchmark Results

### Off-Chain Performance

#### Verification Benchmark (BMuSig2)
```
⚡ VERIFICATION BENCHMARK
============================================================
🔐 Generating proof...
   Proof size: 27,395 bytes
   Prove time: 6.81s

🔍 Verifying proof (10 iterations)...
   Total verify time: 880.32ms
   Avg verify time: 88.03ms

📊 SUMMARY:
   Prove: 6.81s
   Verify: 88.03ms (77.4x faster)
```

#### Scaling Benchmark (Snowblind)
```
| Signers | Total Time | Per-Signer | Signature Size |
|---------|------------|------------|----------------|
|       1 |    3.48ms  |    3.48ms  |             65 |
|       3 |    6.32ms  |    2.11ms  |             65 |
|       5 |    7.22ms  |    1.44ms  |             65 |
|      10 |    9.51ms  |   950.66µs |             65 |
|      20 |   18.86ms  |   943.17µs |             65 |
|      50 |   46.84ms  |   936.79µs |             65 |
|     100 |   94.54ms  |   945.35µs |             65 |
```

#### Scheme Comparison
```
🏁 SCHEME COMPARISON: BMuSig2 vs Snowblind
============================================================

| Signers | BMuSig2 Time | Snowblind Time | Ratio     |
|---------|--------------|----------------|-----------|
|       3 |        6.77s |         2.93ms | 2311.54x  |
|      10 |        6.87s |         9.53ms |  720.84x  |
|      20 |        6.83s |        18.92ms |  360.72x  |
|      50 |        6.79s |        46.99ms |  144.39x  |

📋 NOTE: BMuSig2 includes ZK proof generation (~2s per signer)
        Snowblind uses non-ZK commitments (faster off-chain but O(n) on-chain)
```

### On-Chain Gas Costs

```bash
$ forge test --match-contract BlindSignatureGasBenchmark -vvv

=== Gas Comparison: BMuSig2 (O(1)) vs Snowblind (O(n)) ===

| Signers | BMuSig2 Gas | Snowblind Gas | Savings |
|---------|-------------|---------------|---------|
|       1 |       5,864 |         7,373 |     20% |
|       3 |       5,864 |         9,332 |     37% |
|      10 |       5,864 |        15,838 |     63% |
|      20 |       5,864 |        25,137 |     77% |
|      50 |       5,864 |        53,063 |     89% |
|     100 |       5,864 |        99,698 |     94% |
```

### Theoretical Gas Analysis

```
EC Operations (secp256k1 precompiles):
  - ecMul: ~6,000 gas
  - ecAdd: ~150 gas

BMuSig2 Verification:
  - 2 ecMul (s*G, c*X_agg): 12,000 gas
  - 1 ecAdd (R + c*X_agg): 150 gas
  - Total: ~12,150 gas (CONSTANT)

Snowblind Verification (n signers):
  - 1 ecMul (g^z): 6,000 gas
  - n ecMul (PK_i^exp): n × 6,000 gas
  - n ecAdd (aggregate): n × 150 gas
  - Total: 6,000 + n × 6,150 gas (LINEAR)

For 100 signers:
  BMuSig2:   ~12,150 gas
  Snowblind: ~621,000 gas (51x more expensive!)
```

## 🔧 Technical Details

### BMuSig2 Circuit

The BMuSig2 NIZK circuit (73,099 constraints, padded to 131,072 for Spartan) proves:

```
π = NIZK{(m, ρ):
    C₀ = g^ρ                          // Knowledge of encryption randomness
  ∧ Cmsg = m + H(ek^ρ)[2]             // Message encrypted correctly  
  ∧ c = H(X̃, R̃', m) + β mod q        // Challenge binding
}
```

**Key Components:**
- **Curve Cycle:** secp256k1 (signatures) ↔ secq256k1 (ZK proofs)
- **Proving System:** Spartan NIZK (from personaelabs/spartan-ecdsa)
- **Witness Calculator:** wasmtime WASM runtime
- **Public Inputs:** X_agg, R_agg, c, C0, Cmsg, ek (10 field elements)

### Snowblind Protocol

Snowblind uses Pedersen commitments with DL equality proofs:

1. **Commitment Phase:** Signers commit to nonces A = g^a, B = g^b h^y
2. **Challenge Phase:** User blinds with α, β and distributes challenge
3. **Response Phase:** Signers provide z = a + c·x + y³ (cubic mixing)

**On-Chain Verification:**
```
g^z =?= R · ∏(PK_i^(c + y³))
```

This requires iterating over all n signers' public keys.

## 📈 When to Use Which Scheme

| Use Case | Recommended | Reason |
|----------|-------------|--------|
| Large signer sets (n > 20) | BMuSig2 | O(1) on-chain cost |
| Fast off-chain signing | Snowblind | No ZK overhead |
| Gas-constrained chains | BMuSig2 | Constant verification |
| Low-latency applications | Snowblind | Millisecond signing |
| Privacy-first | BMuSig2 | Hides individual contributions |

## 🧪 Running Tests

```bash
# Rust unit tests
cargo test

# Solidity tests
cd contracts && forge test -vvv

# Gas report
cd contracts && forge test --gas-report
```

## 📚 References

- [Snowblind Paper (2024)](https://eprint.iacr.org/2024/1406) - Blind Multi-Signatures
- [MuSig2](https://eprint.iacr.org/2020/1261) - Two-Round Multi-Signatures
- [Spartan](https://eprint.iacr.org/2019/550) - SNARK without trusted setup
- [BIP-340](https://github.com/bitcoin/bips/blob/master/bip-0340.mediawiki) - Schnorr Signatures

## 📄 License

MIT License
