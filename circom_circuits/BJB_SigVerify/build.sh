#!/bin/bash
# Build script for BJB Schnorr Signature Verification circuit

set -e

CIRCUIT_DIR="$(cd "$(dirname "$0")" && pwd)"
BUILD_DIR="$CIRCUIT_DIR/build"

echo "=== Building BJB Signature Verification Circuit ==="
echo "Circuit dir: $CIRCUIT_DIR"

# Create build directory
mkdir -p "$BUILD_DIR"

# Compile circuit
echo ""
echo "1. Compiling circuit..."
circom "$CIRCUIT_DIR/bjb_sig_verify.circom" \
    --r1cs \
    --wasm \
    --sym \
    -o "$BUILD_DIR" \
    -l "$CIRCUIT_DIR/../circomlib/circuits"

echo ""
echo "2. Circuit info:"
snarkjs r1cs info "$BUILD_DIR/bjb_sig_verify.r1cs"

echo ""
echo "3. Generating powers of tau (for development/testing)..."
if [ ! -f "$BUILD_DIR/pot14_final.ptau" ]; then
    # For a circuit with ~10k constraints, pot14 (2^14 = 16384) should be sufficient
    snarkjs powersoftau new bn128 14 "$BUILD_DIR/pot14_0000.ptau" -v
    snarkjs powersoftau contribute "$BUILD_DIR/pot14_0000.ptau" "$BUILD_DIR/pot14_0001.ptau" \
        --name="First contribution" -v -e="random entropy for bjb sig verify"
    snarkjs powersoftau prepare phase2 "$BUILD_DIR/pot14_0001.ptau" "$BUILD_DIR/pot14_final.ptau" -v
    rm -f "$BUILD_DIR/pot14_0000.ptau" "$BUILD_DIR/pot14_0001.ptau"
fi

echo ""
echo "4. Generating zkey (circuit-specific setup)..."
snarkjs groth16 setup "$BUILD_DIR/bjb_sig_verify.r1cs" "$BUILD_DIR/pot14_final.ptau" "$BUILD_DIR/bjb_sig_verify_0000.zkey"

# Contribute to phase 2
snarkjs zkey contribute "$BUILD_DIR/bjb_sig_verify_0000.zkey" "$BUILD_DIR/bjb_sig_verify_final.zkey" \
    --name="BJB SigVerify contribution" -v -e="more random entropy"
rm -f "$BUILD_DIR/bjb_sig_verify_0000.zkey"

echo ""
echo "5. Exporting verification key..."
snarkjs zkey export verificationkey "$BUILD_DIR/bjb_sig_verify_final.zkey" "$BUILD_DIR/verification_key.json"

echo ""
echo "6. Exporting Solidity verifier..."
snarkjs zkey export solidityverifier "$BUILD_DIR/bjb_sig_verify_final.zkey" "$BUILD_DIR/BJBSigVerifier.sol"

echo ""
echo "=== Build complete! ==="
echo "Files generated in $BUILD_DIR:"
ls -la "$BUILD_DIR"

echo ""
echo "To use in Rust with ark-circom:"
echo "  - WASM: $BUILD_DIR/bjb_sig_verify_js/bjb_sig_verify.wasm"
echo "  - R1CS: $BUILD_DIR/bjb_sig_verify.r1cs"
echo "  - ZKEY: $BUILD_DIR/bjb_sig_verify_final.zkey"
