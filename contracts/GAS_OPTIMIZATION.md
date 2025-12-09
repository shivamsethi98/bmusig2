# Gas-Optimized Verifiers using ecrecover

## Overview

The optimized verifiers replace expensive pure-Solidity EC scalar multiplications (~300K gas each) with witness-based verification using the `ecrecover` precompile (~3K gas each).

## How it Works

### The ecrecover Trick

```solidity
// ecrecover(0, v, r, s) with s = scalar * r returns address(keccak256(scalar * P))
function ecmulVerify(uint256 px, uint256 py, uint256 scalar, uint256 qx, uint256 qy) returns (bool) {
    uint256 s = mulmod(scalar, px, N);
    uint8 v = py % 2 == 0 ? 27 : 28;
    address recovered = ecrecover(0, v, bytes32(px), bytes32(s));
    address expected = address(uint160(uint256(keccak256(abi.encodePacked(qx, qy)))));
    return recovered == expected;
}
```

### Witness-based API

Instead of computing EC multiplications on-chain, the caller provides witness points and the contract verifies via ecrecover.

**BMuSig2 Original API:**
```solidity
verify(xAggX, xAggY, rPrimeX, rPrimeY, sPrime, msgHash)
```

**BMuSig2 Optimized API:**
```solidity
verify(xAggX, xAggY, rPrimeX, rPrimeY, sPrime, msgHash, sGx, sGy, cXx, cXy)
```

**Snowblind Original API:**
```solidity
verify(pubKeyXs[], pubKeyYs[], rBarX, rBarY, yBar, zBar, challenges[])
```

**Snowblind Optimized API:**
```solidity
verify(pubKeyXs[], pubKeyYs[], rBarX, rBarY, yBar, zBar, challenges[], 
       gzWitness[2], hyWitness[2], pkExpWitnessesX[], pkExpWitnessesY[])
```

## Gas Comparison

### BMuSig2SpartanVerifier

| Verifier | Deploy Gas | Verify Gas | Savings |
|----------|------------|------------|---------|
| Original | 769,017 | 1,015,296 | - |
| Optimized | 560,566 | 258,778 | **74%** |

### SnowblindVerifier (3 signers)

| Verifier | Deploy Gas | Verify Gas | Savings |
|----------|------------|------------|---------|
| Original | 1,008,744 | 2,221,501 | - |
| Optimized | 805,043 | 110,488 | **95%** |

### SnowblindVerifier (10 signers)

| Verifier | Deploy Gas | Verify Gas | Savings |
|----------|------------|------------|---------|
| Original | 1,008,744 | 5,772,981 | - |
| Optimized | 805,043 | 256,747 | **95%** |

### Summary Table

| Scheme | Signers | Original Gas | Optimized Gas | Savings |
|--------|---------|--------------|---------------|---------|
| BMuSig2 Spartan | 3 | 1,015,296 | 258,778 | 74% |
| Snowblind | 3 | 2,221,501 | 110,488 | 95% |
| Snowblind | 10 | 5,772,981 | 256,747 | 95% |

## Files

- `contracts/src/EcrecoverEcMul.sol` - Library with ecmulVerify and ecAdd
- `contracts/src/BMuSig2SpartanVerifierOptimized.sol` - Optimized BMuSig2 verifier
- `contracts/src/SnowblindVerifierOptimized.sol` - Optimized Snowblind verifier
- `eval/src/bin/bmusig2_optimized_e2e.rs` - BMuSig2 E2E comparison test
- `eval/src/bin/snowblind_optimized_e2e.rs` - Snowblind E2E comparison test

## Security Notes

TODO: Consider adding `isOnCurve` validation for witness points in production. Invalid witnesses will fail the final equality check, but explicit validation adds defense-in-depth.

## References

- [ethresear.ch: ecrecover for ecMul](https://ethresear.ch/t/you-can-kinda-abuse-ecrecover-to-do-ecmul-in-secp256k1-today/2384)
- NuCypher Numerology library for Jacobian EC addition
