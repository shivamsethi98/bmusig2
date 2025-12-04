# BMuSig2 / BJB_BMuSig2 NIZK Debugging Log

**Last Updated**: December 2024  
**Status**: 
- Spartan-ECDSA (secp256k1): Working ✅
- BJB_BMuSig2 (Baby Jubjub): In Progress - PoseidonEx mismatch 🔄

---

## Table of Contents

1. [Executive Summary](#executive-summary)
2. [Architecture Overview](#architecture-overview)
3. [Solved Issues - Spartan-ECDSA](#solved-issues---spartan-ecdsa)
4. [Current Issue - BJB_BMuSig2](#current-issue---bjb_bmusig2)
5. [Critical Knowledge: Poseidon Hash](#critical-knowledge-poseidon-hash)
6. [Critical Knowledge: Byte Ordering & Field Representations](#critical-knowledge-byte-ordering--field-representations)
7. [Critical Knowledge: ark-circom Integration](#critical-knowledge-ark-circom-integration)
8. [Critical Knowledge: Rust Toolchain Compatibility](#critical-knowledge-rust-toolchain-compatibility)
9. [Performance Benchmarks](#performance-benchmarks)
10. [Debugging Techniques](#debugging-techniques)
11. [Files Reference](#files-reference)

---

## Executive Summary

This project implements blind multi-signatures using NIZK proofs. We have two implementations:

| Implementation | Curve | Proof System | Constraints | Proving Time | Status |
|----------------|-------|--------------|-------------|--------------|--------|
| **Spartan-ECDSA** | secp256k1 | Spartan | ~262,000 | ~250 seconds | ✅ Working |
| **BJB_BMuSig2** | Baby Jubjub | Groth16 | ~17,865 | ~0.6 seconds | 🔄 PoseidonEx issue |

**Key Insight**: Baby Jubjub is **400x faster** because:
1. Native BN254 field arithmetic (no BigInt chopping)
2. Poseidon hash (native) instead of SHA256 (bit operations)
3. EscalarMul (~750 constraints) vs Secp256k1Mul (~40k)

---

## Architecture Overview

### The Circom ↔ Rust Bridge

```
┌─────────────────┐     ┌──────────────────┐     ┌─────────────────┐
│   circuit.circom │────▶│  circom compiler  │────▶│  circuit.r1cs   │
│                 │     │                  │     │  circuit.wasm   │
└─────────────────┘     └──────────────────┘     └─────────────────┘
                                                          │
                                                          ▼
                        ┌──────────────────────────────────────────┐
                        │             ark-circom                    │
                        │  - Reads .r1cs (constraint system)       │
                        │  - Runs .wasm (witness generation)       │
                        │  - Converts to arkworks types            │
                        └──────────────────────────────────────────┘
                                                          │
                                                          ▼
                        ┌──────────────────────────────────────────┐
                        │         ark-groth16 / spartan            │
                        │  - Generates proofs from R1CS + witness  │
                        │  - Verifies proofs                       │
                        └──────────────────────────────────────────┘
```

### Field Relationship for secp256k1/secq256k1

```
secp256k1:
  - Base field (Fq):   p = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEFFFFFC2F
  - Scalar field (Fr): q = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141

secq256k1 (the "twisted" curve):
  - Base field:   secp256k1's scalar field (q)
  - Scalar field: secp256k1's base field (p)

This duality is why:
  - Point coordinates are in secp256k1's base field (Fq)
  - Scalars (like secret keys) are in secp256k1's scalar field (Fr)
  - But the circuit operates over secq256k1's fields (which are swapped!)
```

### Field Relationship for Baby Jubjub / BN254

```
BN254 (the SNARK-friendly curve):
  - Scalar field (Fr): ~254 bits - THIS IS THE CIRCUIT'S NATIVE FIELD

Baby Jubjub (embedded in BN254):
  - Base field:   BN254's scalar field (Fr) - NATIVE!
  - Scalar field: ~251 bits (subgroup order)

This is why BJB is so efficient:
  - No field conversion needed
  - Points use native Fr coordinates
  - All arithmetic is native
```

---

## Solved Issues - Spartan-ECDSA

### Issue 1: ✅ SHA256 Witness Byte Order

**Problem**: The circuit's `Bits2Num` interprets bits differently than standard byte order.

**Root Cause**: 
- Circuit: `Num2Bits` outputs `bit[i] = (n >> i) & 1` (LSB at index 0)
- SHA256 in circuit packs: `byte[i] = Σ(in[8*i + j] * 2^(7-j))` (MSB first within byte)
- `Bits2Num` interprets: `out = Σ(in[j] * 2^j)`

**What We Tried**:
1. ❌ Standard SHA256 then interpret as LE - wrong
2. ❌ Standard SHA256 then reverse bytes - wrong
3. ✅ Match circuit's exact bit manipulation

**Solution**: `compute_sha256_witness()` replicates the circuit's bit interpretation:
```rust
fn compute_sha256_witness(witness: &[[u8; 32]; 8]) -> [u8; 32] {
    // 1. Convert each witness to bits (LSB first, matching Num2Bits)
    // 2. Pack bits into bytes for SHA256 (bit[0] = MSB of byte[0])
    // 3. Compute SHA256
    // 4. Interpret output with Bits2Num semantics (bit[j] contributes 2^j)
}
```

**Test**: `test_sha256_witness_matches_circuit` - PASSES ✅

---

### Issue 2: ✅ SEC1 Encoding (from_repr / to_repr)

**Problem**: Field element serialization was using wrong byte order.

**Root Cause**:
- `ark_ff::from_repr()` expects **big-endian** bytes (SEC1 standard)
- `ff::PrimeField::from_repr()` (different crate!) expects **little-endian** bytes
- We were mixing these conventions

**What We Tried**:
1. ❌ Assuming both crates use same convention
2. ❌ Guessing byte order based on output
3. ✅ Reading the actual trait documentation for each crate

**Solution**:
```rust
// For secq256k1 (uses ff crate - expects LE internally but to_repr returns BE)
fn bytes_to_secq_fe(bytes: &[u8; 32]) -> SecqFieldElement {
    let mut be = *bytes;
    be.reverse();  // LE -> BE for SEC1 repr
    SecqFieldElement::from_repr(be.into()).unwrap()
}

fn secq_fe_to_bytes(fe: &SecqFieldElement) -> [u8; 32] {
    let be_bytes: [u8; 32] = fe.to_repr().into();
    let mut le_bytes = be_bytes;
    le_bytes.reverse();  // BE -> LE for consistency
    le_bytes
}

// For arkworks (uses ark_ff - from_le_bytes_mod_order is clearest)
let fr = Fr::from_le_bytes_mod_order(&le_bytes);
```

**Key Insight**: Always use `from_le_bytes_mod_order` for arkworks types - it's unambiguous.

---

### Issue 3: ✅ Generator Point Mismatch

**Problem**: Circuit uses different generator than standard secp256k1.

**Root Cause**: The circuit's `Secp256k1` template uses a **non-standard generator**:
```
Standard secp256k1 G.x: 55066263022277343669578718895168534326250603453777594175500187360389116729240
Circuit's G.x:          65485170049033141755572552932091555440395722142984193594072873483228125624049
```

Both are valid points on the curve, but using the wrong one causes `C0 = G * rho` to fail verification.

**What We Tried**:
1. ❌ Using `Projective::generator()` - wrong G
2. ❌ Assuming circuit follows standards - it doesn't always!
3. ✅ Extracted G coordinates from circuit source code

**Solution**:
```rust
const CIRCUIT_GX: &str = "65485170049033141755572552932091555440395722142984193594072873483228125624049";
const CIRCUIT_GY: &str = "73163377763031141032501259779738441094247887834941211187427503803434828368457";

pub(crate) fn circuit_generator() -> Projective {
    let gx = Fq::from_le_bytes_mod_order(&gx_bytes);
    let gy = Fq::from_le_bytes_mod_order(&gy_bytes);
    Affine::new(gx, gy).into()
}
```

**CRITICAL LESSON**: Always verify what generator point the circuit uses!

---

### Issue 4: ✅ Poseidon Constants Mismatch (secp256k1)

**Problem**: Rust Poseidon hash output didn't match circuit.

**Root Cause**: Poseidon requires specific **round constants** and **MDS matrix**. These are field-specific and must match exactly.

**What We Tried**:
1. ❌ Using generic Poseidon implementation with computed constants
2. ❌ Using Neptune (for BLS12-381) constants
3. ✅ Extracted exact constants from circomlib for secq256k1 field

**Solution**: Created `poseidon_k256.rs` with constants from circomlib, matching their `--prime secq256k1` option:
```rust
// From circomlib/test/poseidon.js with --prime secq256k1
pub const ROUND_CONSTANTS: [FieldElement; 192] = [...];
pub const MDS_MATRIX: [[FieldElement; 3]; 3] = [...];
```

**Test**: `test_poseidon_simple` verifies `Poseidon(1, 2) = 16683200200161271854709607420656450536732277545663173621568658205610401188074` ✅

---

### Issue 5: ✅ PoseidonEx Full State Output

**Problem**: Circuit uses `PoseidonEx(2, 3)` which outputs 3 values from internal state, but Rust only returned 1.

**Root Cause**: 
- Standard Poseidon returns `state[1]` (the hash)
- `PoseidonEx(nInputs, nOuts)` returns `state[0..nOuts]` (multiple outputs from sponge)
- The circuit uses `out[0]` for alpha, `out[2]` for beta/msg_blind

**Solution**: Added `hash_full_state()` function:
```rust
pub fn hash_full_state(input: &[FieldElement; 2]) -> [FieldElement; 3] {
    let constants = PoseidonConstants::new(...);
    let mut poseidon = Poseidon::new(constants);
    let _ = poseidon.hash(input);  // Run permutation
    poseidon.state  // Return ALL 3 state elements
}
```

**Test**: `test_poseidon_ex_matches_circuit` verifies all 3 outputs ✅

---

### Issue 6: ✅ Random vs Derived Blinding Factors

**Problem**: Circuit failed with "Assert Failed" on challenge verification.

**Root Cause**: 
- Rust code was generating **random** alpha and beta values
- Circuit **derives** alpha and beta from `PoseidonEx(ek * rho)`
- These MUST match for the constraint `c === computed_c` to pass

**Solution**: Rust derives blinding factors exactly like the circuit:
```rust
// In User Round 0:
let ek_rho = (ek * rho).into_affine();
let (alpha, _, beta) = compute_poseidon_blinding(ek_rho.x, ek_rho.y);
// Now alpha and beta MATCH what the circuit will compute!
```

---

## Current Issue - BJB_BMuSig2

### Status: 🔄 PoseidonEx Multi-Output Not Implemented

**Problem**: BJB circuit uses `PoseidonEx(2, 3)` which requires 3 outputs, but `light-poseidon` only returns 1.

**What the circuit does**:
```circom
component hashBlind = PoseidonEx(2, 3);
hashBlind.initialState <== 0;
hashBlind.inputs[0] <== ek_rho.out[0];
hashBlind.inputs[1] <== ek_rho.out[1];

var alpha = hashBlind.out[0];      // First state element
var beta = hashBlind.out[2];       // Third state element  
var msg_blind = hashBlind.out[2];  // Same as beta
```

**What `light-poseidon` does**:
```rust
// Only returns state[0] after permutation
fn hash(&mut self, inputs: &[F]) -> Result<F, PoseidonError> {
    // ... run permutation ...
    let result = self.state[0];  // ← Only one element!
    self.state.clear();
    Ok(result)
}
```

**Current Workaround (WRONG)**:
```rust
// This does NOT match PoseidonEx semantics!
let out0 = poseidon.hash(&[input0, input1]);
let out1 = poseidon.hash(&[out0, Fr::from(1u64)]);  // WRONG!
let out2 = poseidon.hash(&[out1, Fr::from(2u64)]);  // WRONG!
```

**Correct Solution Options**:

1. **Fork `light-poseidon`**: Expose `self.state` after permutation
2. **Port from `spartan-ecdsa/poseidon`**: The secq256k1 implementation has `hash_full_state()` that returns all 3 state elements
3. **Implement PoseidonEx manually**: Copy the permutation logic with BN254 constants

**Recommended Approach**: Port the pattern from `poseidon_k256.rs`:
```rust
// In spartan-ecdsa/packages/poseidon/src/poseidon_k256.rs
pub fn hash_full_state(input: &[FieldElement; 2]) -> [FieldElement; 3] {
    let mut poseidon = Poseidon::new(constants);
    let _ = poseidon.hash(input);
    poseidon.state  // Returns ALL 3 elements!
}
```

We need the same for BN254, but `light-poseidon`'s `state` field is private.

---

## Critical Knowledge: Poseidon Hash

### Understanding Poseidon Parameters

Poseidon is parameterized by:
- **t (width)**: State size = nInputs + 1 (capacity)
- **α (alpha)**: S-box exponent, typically 5 (x^5)
- **R_F (full rounds)**: Typically 8
- **R_P (partial rounds)**: Varies by width, e.g., 57 for t=3
- **Round constants (ARK)**: Field-specific, length = t * R_F + R_P
- **MDS matrix**: t × t matrix for mixing

### Poseidon vs PoseidonEx

| Feature | `Poseidon(n)` | `PoseidonEx(n, k)` |
|---------|---------------|---------------------|
| Inputs | n field elements | n field elements |
| Outputs | 1 (state[1]) | k (state[0..k]) |
| Initial state | [0, input0, input1, ...] | [initialState, input0, input1, ...] |
| Use case | Hash function | PRF / key derivation |

### Poseidon Sponge Construction

For hashing more than `t-1` inputs, circuits use a **sponge**:
```circom
// PoseidonSponge7: Hash 7 inputs using chained Poseidon(2) calls
h1 = Poseidon(in[0], in[1])
h2 = Poseidon(h1, in[2])
h3 = Poseidon(h2, in[3])
h4 = Poseidon(h3, in[4])
h5 = Poseidon(h4, in[5])
h6 = Poseidon(h5, in[6])
out = h6
```

### Library-Specific Poseidon Implementations

| Library | Field | `new_circom()` | Full State | Notes |
|---------|-------|----------------|------------|-------|
| `light-poseidon` | BN254/Fr | ✅ Yes | ❌ No | Circomlib-compatible constants |
| `ark-crypto-primitives` | Generic | ❌ No | ✅ Yes (sponge) | Computes constants from seed |
| `neptune` | BLS12-381 | ❌ No | ✅ Yes | For Filecoin |
| `poseidon` (spartan-ecdsa) | secq256k1 | ✅ Yes | ✅ Yes | Custom impl |

**CRITICAL**: `light-poseidon`'s `new_circom()` uses **iden3/circomlib constants** which match the circuit. Using `ark-crypto-primitives` with computed constants will **NOT** match!

### Verifying Poseidon Correctness

Always test against known values:
```rust
#[test]
fn test_poseidon_matches_circomlib() {
    let mut poseidon = Poseidon::<Fr>::new_circom(2).unwrap();
    let hash = poseidon.hash(&[Fr::from(1u64), Fr::from(2u64)]).unwrap();
    
    // Expected from circomlib: poseidon([1, 2])
    let expected: Fr = "7853200120776062878684798364095072458815029376092732009249414926327459813530".parse().unwrap();
    assert_eq!(hash, expected);
}
```

---

## Critical Knowledge: Byte Ordering & Field Representations

### The Three Byte Orders You'll Encounter

1. **Little-Endian (LE)**: LSB at index 0
   - Used by: arkworks internal representation, most wire formats
   - Example: `[0x78, 0x56, 0x34, 0x12]` = 0x12345678

2. **Big-Endian (BE)**: MSB at index 0
   - Used by: SEC1 encoding, `to_repr()` in many crates
   - Example: `[0x12, 0x34, 0x56, 0x78]` = 0x12345678

3. **Montgomery Form**: Internal representation for fast arithmetic
   - Used by: All arkworks field types internally
   - **Never** serialize directly - always use `into_bigint()` first

### Safe Conversion Patterns

```rust
// arkworks Fr → bytes (SAFE)
fn fr_to_le_bytes(fr: &Fr) -> [u8; 32] {
    let bigint = fr.into_bigint();
    let mut bytes = [0u8; 32];
    for (i, limb) in bigint.0.iter().enumerate() {
        bytes[i*8..(i+1)*8].copy_from_slice(&limb.to_le_bytes());
    }
    bytes
}

// bytes → arkworks Fr (SAFE)
let fr = Fr::from_le_bytes_mod_order(&le_bytes);

// DON'T DO THIS:
let fr = Fr::from(BigUint::from_bytes_le(&bytes));  // May overflow!
```

### Point Serialization

```rust
// Compressed format (33 bytes for secp256k1, 32 bytes for BJB)
let compressed = point.serialize_compressed();

// Get coordinates separately
let affine = point.into_affine();
let x: Fq = *affine.x().unwrap();
let y: Fq = *affine.y().unwrap();
```

---

## Critical Knowledge: ark-circom Integration

### Version Compatibility Matrix

| ark-circom | arkworks | wasmer | Rust | Notes |
|------------|----------|--------|------|-------|
| 0.1.0 | 0.4.x | 2.x | Any | Old, stable |
| 0.5.0 | 0.5.x | 4.4.0 | ≤1.85.0 | **Current** |
| 0.5.0 | 0.5.x | 4.4.0 | 1.91.1 | ❌ `__rust_probestack` error |

### The Wasmer Linking Error

**Symptom**:
```
rust-lld: error: undefined symbol: __rust_probestack
>>> referenced by libcalls.rs:668 (src/libcalls.rs:668)
>>> wasmer_vm.c14861fdc9085cec-cgu.05.rcgu.o:(wasmer_vm_probestack)
```

**Cause**: Rust 1.91.1 changed stack probing ABI, breaking wasmer 4.4.0

**Solution**: Use Rust 1.85.0:
```bash
rustup install 1.85.0
cargo +1.85.0 build
```

### API Changes Between ark-circom Versions

```rust
// ark-circom 0.1.0 (arkworks 0.4)
let cfg = CircomConfig::<Bn254>::new(wasm_path, r1cs_path)?;
let builder = CircomBuilder::new(cfg);

// ark-circom 0.5.0 (arkworks 0.5)
let cfg = CircomConfig::<Fr>::new(wasm_path, r1cs_path)?;  // Fr not Bn254!
let builder = CircomBuilder::new(cfg);

// Also:
// Group → PrimeGroup
// use ark_ec::Group → use ark_ec::{CurveGroup, PrimeGroup}
```

### Async Witness Generation

ark-circom 0.5.0 uses async witness generation:
```rust
// Need tokio runtime
[dependencies]
tokio = { version = "1", features = ["rt-multi-thread", "macros"] }

// Usage
#[tokio::main]
async fn main() {
    let circom = builder.build().await?;  // Note: await!
}
```

### Constraint Debugging

When a constraint fails:
```rust
use ark_relations::r1cs::{ConstraintSynthesizer, ConstraintSystem};

let cs = ConstraintSystem::<Fr>::new_ref();
circom.generate_constraints(cs.clone()).unwrap();

if !cs.is_satisfied().unwrap() {
    println!("Unsatisfied constraint: {:?}", cs.which_is_unsatisfied().unwrap());
    // Returns: Some("277") - the constraint index
}
```

To find which circuit line corresponds to constraint 277:
1. Look at the `.sym` file generated by circom
2. Or add `log()` statements in the circuit and enable `--inspect`

---

## Critical Knowledge: Rust Toolchain Compatibility

### Recommended Setup

```bash
# Install required Rust version
rustup install 1.85.0

# Set as default for this project
echo "1.85.0" > rust-toolchain.toml
# Or use +1.85.0 flag: cargo +1.85.0 build
```

### cargo +version Syntax

```bash
# Build with specific version
cargo +1.85.0 build

# Run tests with specific version
cargo +1.85.0 test

# Run example with specific version
cargo +1.85.0 run --example proof_test
```

---

## Performance Benchmarks

### Spartan-ECDSA (secp256k1)

| Operation | Time |
|-----------|------|
| Circuit init (one-time) | ~10s |
| User proof generation | ~250s |
| Signer verify + sign | ~2s |
| Proof size | ~38KB |
| Constraints | ~262,000 |

### BJB_BMuSig2 (Baby Jubjub)

| Operation | Time |
|-----------|------|
| Circuit setup (one-time) | ~10s |
| User proof generation | **~0.6s** ⚡ |
| Proof size | ~128 bytes |
| Constraints | ~17,865 |

**Speedup**: 400x faster proving time!

---

## Debugging Techniques

### 1. Print Circuit Inputs

In Rust before calling the prover:
```rust
for (name, values) in &witness_inputs {
    println!("{}: {:?}", name, values);
}
```

### 2. Enable Circom Logging

In the circuit:
```circom
log("Step 1: msg =", msg);
log("Step 2: b =", hashB.out);
```

Compile with: `circom --inspect circuit.circom`

### 3. Test Components in Isolation

Create minimal test circuits:
```circom
template TestPoseidon() {
    signal input a;
    signal input b;
    signal output out;
    
    component h = Poseidon(2);
    h.inputs[0] <== a;
    h.inputs[1] <== b;
    out <== h.out;
    
    log("Poseidon(", a, ",", b, ") =", out);
}
```

### 4. Compare Field Elements

```rust
fn print_fe_decimal(fe: &Fr) -> String {
    let bytes = fr_to_le_bytes(fe);
    num_bigint::BigUint::from_bytes_le(&bytes).to_string()
}

println!("Rust computed: {}", print_fe_decimal(&computed));
println!("Circuit expects: {}", print_fe_decimal(&expected));
```

### 5. Verify Constraint Satisfaction Before Proving

```rust
let cs = ConstraintSystem::<Fr>::new_ref();
circom.generate_constraints(cs.clone()).unwrap();
assert!(cs.is_satisfied().unwrap(), 
    "Unsatisfied: {:?}", cs.which_is_unsatisfied());
```

---

## Files Reference

### Spartan-ECDSA (Working)

| File | Purpose |
|------|---------|
| `schemes/concurrent_schnorr/protocol.rs` | Full protocol implementation |
| `schemes/concurrent_schnorr/nizk.rs` | Spartan prover/verifier |
| `spartan-ecdsa/packages/poseidon/src/lib.rs` | Poseidon implementation |
| `spartan-ecdsa/packages/poseidon/src/k256_consts.rs` | secq256k1 constants |
| `spartan-ecdsa/packages/poseidon/src/poseidon_k256.rs` | `hash_full_state()` |
| `Blind-Schnorr-Signatures/BMuSig2/bmusig2.circom` | Circuit definition |

### BJB_BMuSig2 (In Progress)

| File | Purpose |
|------|---------|
| `schemes/bjb_bmusig2/protocol.rs` | Protocol implementation |
| `schemes/bjb_bmusig2/nizk.rs` | Groth16 prover/verifier |
| `schemes/bjb_bmusig2/poseidon.rs` | BN254 Poseidon (needs PoseidonEx!) |
| `Blind-Schnorr-Signatures/BJB_BMuSig2/bmusig2_bjb.circom` | Circuit definition |

### Circuit Files

| Circuit | Location | Constraints |
|---------|----------|-------------|
| BMuSig2 (secp256k1) | `Blind-Schnorr-Signatures/BMuSig2/` | ~262k |
| BJB_BMuSig2 | `Blind-Schnorr-Signatures/BJB_BMuSig2/` | ~17.8k |

---

## Lessons Learned

1. **Always verify generator points** - Circuits may use non-standard generators
2. **Poseidon constants are field-specific** - Can't reuse between fields
3. **Byte order matters everywhere** - Document your convention and stick to it
4. **Test components in isolation** - Don't debug the whole protocol at once
5. **Read the trait documentation** - `from_repr` behaves differently in different crates
6. **Check Rust version compatibility** - Newer isn't always better
7. **Blinding factors must be derived, not random** - Circuit recomputes them!
8. **PoseidonEx ≠ Poseidon** - Multi-output sponge is different from single hash

---

## Next Steps

1. **Implement `hash_full_state()` for BN254**
   - Either fork `light-poseidon` to expose state
   - Or create custom implementation with circomlib constants

2. **Verify PoseidonEx output against circuit**
   - Create test circuit that outputs all 3 values
   - Compare Rust output to circuit output

3. **Complete BJB_BMuSig2 integration**
   - Wire up correct PoseidonEx
   - Run full protocol test

4. **Performance optimization**
   - Consider parallel proof generation
   - Cache circuit setup (ProvingKey)

---

*Last updated: December 2024*
