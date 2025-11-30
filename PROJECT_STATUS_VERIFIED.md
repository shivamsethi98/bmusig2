# BMuSig2 Project Status - VERIFIED

**Date**: 29 November 2025  
**Status**: ✅ **COMPILES** - 9/11 tests pass, 2 fail (circuit constraint issue)

---

## Executive Summary

The `concurrent_schnorr` crate now **compiles and mostly works**. Dependencies fixed:

```toml
# Added to Cargo.toml:
libspartan = { git = "https://github.com/personaelabs/spartan-ecdsa", package = "spartan" }
circuit_reader = { git = "https://github.com/personaelabs/spartan-ecdsa" }
poseidon = { git = "https://github.com/personaelabs/spartan-ecdsa" }
secq256k1 = { git = "https://github.com/personaelabs/spartan-ecdsa" }
merlin = "3.0"
ff = "0.12"  # Must match poseidon's ff version
wasmtime = "8.0"
```

---

## Test Results

```
cargo test --package concurrent_schnorr

test result: 9 passed; 2 failed
```

### ✅ Passing Tests
- `test_sha256_witness_matches_circuit`
- `test_poseidon_simple`
- `test_poseidon_sponge_matches_circuit`
- `test_poseidon_sponge_with_real_values`
- `test_poseidon_ex_matches_circuit`
- `test_print_secp256k1_generator`
- And 3 others

### ❌ Failing Tests
1. **`test_circuit_load`** - Path issue finding R1CS file
2. **`test_bmusig2_basic_flow`** - Circuit constraint fails at line 306 (challenge verification)

---

## Remaining Bug: Challenge Hash Mismatch

The circuit's final constraint at line 306:
```circom
c === addModq.c    // c = H(R', X, m) + beta
```

### The Problem

**Circuit computes:**
```circom
c' = SHA256(R'.x || X.x || msg)  // 3 x 256-bit field elements
c = c' + beta
```
Where:
- `R'.x` = x-coordinate of blinded nonce (256 bits)
- `X.x` = x-coordinate of aggregate pubkey (256 bits)
- `msg` = SHA256(witness_data) as field element (256 bits)

**Rust computes:**
```rust
c' = SHA256("BMuSig2/Challenge" || X_compressed || R'_compressed || msg_bytes)
c = c' + beta
```
Where:
- Domain separator prefix
- Full 33-byte compressed points
- Raw message bytes (not the hash)

### Fix Required
Update `compute_challenge()` in protocol.rs to match circuit:
```rust
fn compute_challenge(x_agg: &Projective, r_prime: &Projective, msg_hash: &[u8; 32]) -> Fr {
    // Match circuit: SHA256(R'.x || X.x || msg_hash)
    let r_prime_affine = r_prime.into_affine();
    let x_agg_affine = x_agg.into_affine();
    
    let mut hasher = Sha256::new();
    // R'.x as 256-bit LE (matching Num2Bits)
    hasher.update(&r_prime_affine.x.to_le_bytes());
    // X.x as 256-bit LE
    hasher.update(&x_agg_affine.x.to_le_bytes());
    // msg_hash as 256-bit (already SHA256 output)
    hasher.update(msg_hash);
    
    let result = hasher.finalize();
    // ... convert to Fr matching circuit's Bits2Num
}
```

---

## Architecture

```
┌─────────────────────────────────────────────────────────────────┐
│                        BMuSig2 Flow                             │
├─────────────────────────────────────────────────────────────────┤
│  User                          │  Signer                        │
│  ──────                        │  ──────                        │
│  1. Init (witness data)   ──────►  2. Generate R1, R2           │
│  3. Receive R1, R2        ◄──────  4. Send nonces               │
│  5. Compute:                   │                                │
│     - msg = SHA256(witness)    │                                │
│     - b = Poseidon(X,R1,R2,m)  │                                │
│     - ek_rho = ek * rho        │                                │
│     - (α,β) = Poseidon(ek_rho) │                                │
│     - R' = R + αG + βX         │                                │
│     - c' = H(X, R', m)         │                                │
│     - c = c' + β               │                                │
│  6. Generate NIZK proof   ──────►  7. Verify proof              │
│  8. Receive partial sig   ◄──────  9. Sign if proof valid       │
│  10. Unblind signature         │                                │
└─────────────────────────────────────────────────────────────────┘
```

---

## Files Changed

| File | Change |
|------|--------|
| `lib.rs` | Exports correct modules (nizk, protocol, etc.) |
| `Cargo.toml` | Added spartan-ecdsa git deps, wasmtime, ff 0.12 |
| `nizk.rs` | Removed `extern crate spartan` (not needed) |

---

## Next Steps

1. **Debug R' computation**: Verify that R' = R + αG + βX uses circuit's G
2. **Debug challenge hash**: Verify H(X, R', m) computation matches circuit
3. **Check field conversions**: secp256k1 Fr ↔ secq256k1 field elements
4. **Run JS witness generator**: Use `node generate_witness.js` to see exact circuit values
