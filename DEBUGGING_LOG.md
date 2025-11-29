# BMuSig2 NIZK Debugging Log

**Date**: November 2024  
**Status**: Circuit still failing with "Assert Failed"

---

## Summary of Issues Found and Fixed

### 1. ✅ FIXED: SHA256 Witness Byte Order

**Problem**: The circuit's `Bits2Num` interprets bits as `out = Σ(in[j] × 2^j)` where `in[0]` is the MSB of the hash.

**Solution**: `compute_sha256_witness()` now returns little-endian bytes that match the circuit's Bits2Num output interpretation.

**Test**: `test_sha256_witness_matches_circuit` - PASSES

---

### 2. ✅ FIXED: SEC1 Encoding (from_repr / to_repr)

**Problem**: `ark_ff::from_repr()` expects **big-endian** bytes (SEC1 standard), but we were passing little-endian.

**Solution**:
```rust
fn bytes_to_secq_fe(bytes: &[u8; 32]) -> SecqFieldElement {
    let mut be = *bytes;
    be.reverse();  // LE -> BE for SEC1
    SecqFieldElement::from_repr(be.into()).unwrap()
}

fn secq_fe_to_bytes(fe: &SecqFieldElement) -> [u8; 32] {
    let mut le: [u8; 32] = fe.to_repr().into();
    le.reverse();  // BE -> LE for consistency
    le
}
```

**Test**: Poseidon sponge tests - ALL PASS

---

### 3. ✅ FIXED: Generator Point Mismatch

**Problem**: The circuit uses a **DIFFERENT generator point G** than the standard secp256k1 generator!

| Generator | X coordinate |
|-----------|--------------|
| Standard secp256k1 | 55066263022277343669578718895168534326250603453777594175500187360389116729240 |
| Circuit's G | 65485170049033141755572552932091555440395722142984193594072873483228125624049 |

Both points are valid (on the curve), but they're different. This affects:
- `C0 = G * rho`
- `ek = G * ek_scalar`

**Solution**: Added `circuit_generator()` function and replaced `Projective::generator()` in Round 0 and Round 1.

**Location**: `protocol.rs` lines 44-60, 292-293, 344-345

---

## Current State: Still Failing

The circuit still outputs "Assert Failed". The constraint that's failing is **line 306** - the final challenge verification:

```
c === addModq.c    // c = H(R', X, m) + beta
```

**Computed c**: 58139358214702567313706698378053088062451674354646467403417412670844706541612  
**Provided c**: 28876112774770884500303290410131144047738503270508399405583151383443431474793

### ROOT CAUSE IDENTIFIED

The Rust code uses **`state.beta`** which is a random `Fr` generated in Round 0.

But the circuit derives **`beta = PoseidonEx(ek_rho)[2]`** internally!

The Rust code computes `c_blinded = c_prime + state.beta` but the circuit expects `c = H(R', X, m) + PoseidonEx(ek_rho)[2]`.

**FIX NEEDED**: The Rust code must derive alpha and beta from the same Poseidon hash of ek_rho that the circuit uses, NOT use random values.

---

## Key Technical Details

### Field Relationships
```
secp256k1 base field:   p = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEFFFFFC2F
secp256k1 scalar field: q = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141

secq256k1 base field:   p = secp256k1's q (the scalar field)
secq256k1 scalar field: q = secp256k1's p (the base field)
```

### Bits2Num Semantics
The circuit's `Bits2Num` component computes:
```
out = Σ(in[j] × 2^j) for j = 0 to 255
```
Where `in[0]` corresponds to the **MSB** of the SHA256 output.

### Poseidon Sponge Confirmed Working
```
Input: (x, y) = (100, 200)
Output: [alpha, beta, msg_blind] = [
  14802842...
  28200896...
  10627178...
]
```

---

## What Remains Unclear

1. **Why does proof generation succeed but verification fail?**
   - The prover outputs "Assert Failed" but still produces 38KB of proof bytes
   - This suggests the circuit witness computation has issues

2. **Which specific constraint is failing?**
   - Need to run the circuit with logging enabled to see exactly where it fails
   - The circuit has `log()` statements at each step

3. **Is `ek * rho` being computed correctly?**
   - Uses Secp256k1ScalarMul which should use the circuit's internal G
   - But `ek` is computed as `circuit_generator() * ek_scalar` in Rust

---

## Recommended Next Steps

1. **Add manual test** to verify each public input matches circuit expectations
2. **Run circuit in isolation** with known test values
3. **Check if ek uses the right generator** - trace through Secp256k1ScalarMul component
4. **Consider simplifying** - remove bloated debug code

---

## Files Modified

| File | Changes |
|------|---------|
| `protocol.rs` | Added `circuit_generator()`, fixed byte encoding, added debug output |
| `poseidon_k256.rs` | Created Poseidon sponge implementation |

---

## Code Bloat Warning

The debugging process has added significant debug output. Once fixed, clean up:
- `eprintln!` statements in `build_public_inputs()`
- `println!` statements for DEBUG circuit inputs
- Unused imports and test functions
