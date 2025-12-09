# Circom Circuits

This directory contains the circom circuits for BMuSig2 blind multi-signature schemes.

## Structure

```
circom_circuits/
├── BMuSig2_secp256k1/        # BMuSig2 circuit for secp256k1 curve
│   └── bmusig2_secp256k1.circom
├── BMuSig2_bjb/              # BMuSig2 circuit for Baby Jubjub (BN254)
│   └── bmusig2_bjb.circom
├── secp256k1/                # secp256k1 curve arithmetic helpers
│   ├── add.circom           # Point addition (complete and incomplete)
│   ├── double.circom        # Point doubling
│   └── mul.circom           # Scalar multiplication
└── circomlib/                # Standard circom library
    └── circuits/
        ├── poseidon_secq.circom      # Poseidon hash for secq256k1
        ├── poseidon.circom           # Poseidon hash for BN254
        ├── babyjub.circom           # Baby Jubjub curve operations
        ├── sha256/                  # SHA256 hash
        └── ... (other utilities)
```

## Variants

### BMuSig2_secp256k1
- **Curve**: secp256k1 (same as Bitcoin/Ethereum)
- **Arithmetization field**: secq256k1 (the scalar field of secp256k1)
- **Hash**: Poseidon with secq256k1 constants
- **Use case**: Ethereum/Bitcoin-compatible blind multisignatures

### BMuSig2_bjb
- **Curve**: Baby Jubjub (embedded in BN254)
- **Arithmetization field**: BN254 scalar field
- **Hash**: Poseidon with BN254 constants
- **Use case**: Groth16 proof system with ark-circom

## Important Notes

- **circomlib is NOT tracked in git** - it's copied from `Blind-Schnorr-Signatures/circomlib` during setup
- The two variants use **different Poseidon constants** appropriate for their respective fields
- secp256k1 circuit uses native field arithmetic (secq = secp prime)
- BJB circuit uses Baby Jubjub embedded in BN254

## Building Circuits

Circuits need to be compiled with circom 2.1.2+ to generate .r1cs and .wasm files:

```bash
# Install circom (if not already installed)
# See: https://docs.circom.io/getting-started/installation/

# Compile secp256k1 variant
cd BMuSig2_secp256k1
circom bmusig2_secp256k1.circom --r1cs --wasm --sym --c

# Compile BJB variant  
cd ../BMuSig2_bjb
circom bmusig2_bjb.circom --r1cs --wasm --sym --c
```

## Integration with Rust

- **BMuSig2_secp256k1**: Used by `schemes/bmusig_spartan` (Spartan NIZK)
- **BMuSig2_bjb**: Used by `schemes/bjb_bmusig2` (Groth16 SNARK via ark-circom)
