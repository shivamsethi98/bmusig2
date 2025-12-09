#!/bin/bash
# Build script for BJB_BMuSig2 circuit
# Uses standard circom (BN254 field) for Groth16 proving

set -e

CIRCUIT_NAME="bmusig2_bjb"
BUILD_DIR="build"
PTAU_FILE="powersOfTau28_hez_final_16.ptau"  # 2^16 = 65536 constraints max

cd "$(dirname "$0")"

echo "=== BJB_BMuSig2 Circuit Build ==="

# Create build directory
mkdir -p $BUILD_DIR

# Step 1: Compile circuit
echo "[1/6] Compiling circuit..."
circom $CIRCUIT_NAME.circom \
    --r1cs \
    --wasm \
    --sym \
    -o $BUILD_DIR

echo "Circuit compiled. Checking constraint count..."
snarkjs r1cs info $BUILD_DIR/$CIRCUIT_NAME.r1cs

# Step 2: Download Powers of Tau (if not present)
if [ ! -f "$BUILD_DIR/$PTAU_FILE" ]; then
    echo "[2/6] Downloading Powers of Tau ceremony file..."
    curl -L "https://hermez.s3-eu-west-1.amazonaws.com/$PTAU_FILE" -o $BUILD_DIR/$PTAU_FILE
else
    echo "[2/6] Powers of Tau file already exists, skipping download..."
fi

# Step 3: Generate zkey (circuit-specific proving key)
echo "[3/6] Generating proving key (zkey)..."
snarkjs groth16 setup $BUILD_DIR/$CIRCUIT_NAME.r1cs $BUILD_DIR/$PTAU_FILE $BUILD_DIR/${CIRCUIT_NAME}_0000.zkey

# Step 4: Contribute to phase 2 ceremony (adds randomness)
echo "[4/6] Contributing to phase 2 ceremony..."
snarkjs zkey contribute $BUILD_DIR/${CIRCUIT_NAME}_0000.zkey $BUILD_DIR/${CIRCUIT_NAME}_final.zkey \
    --name="BJB_BMuSig2 contribution" -v -e="$(head -c 64 /dev/urandom | xxd -p)"

# Step 5: Export verification key
echo "[5/6] Exporting verification key..."
snarkjs zkey export verificationkey $BUILD_DIR/${CIRCUIT_NAME}_final.zkey $BUILD_DIR/verification_key.json

# Step 6: Generate Solidity verifier (optional, for on-chain verification)
echo "[6/6] Generating Solidity verifier..."
snarkjs zkey export solidityverifier $BUILD_DIR/${CIRCUIT_NAME}_final.zkey $BUILD_DIR/Verifier.sol

echo ""
echo "=== Build Complete ==="
echo "Circuit artifacts in: $BUILD_DIR/"
echo "  - ${CIRCUIT_NAME}.r1cs      (R1CS constraints)"
echo "  - ${CIRCUIT_NAME}_js/       (WASM witness generator)"
echo "  - ${CIRCUIT_NAME}_final.zkey (Proving key)"
echo "  - verification_key.json     (Verification key)"
echo "  - Verifier.sol              (Solidity verifier)"
