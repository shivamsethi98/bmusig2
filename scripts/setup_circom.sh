#!/bin/bash
# Setup script for BlindSchnorrMultiSigner circom circuits
# This installs circomlib and compiles all circuits

set -e

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
PROJECT_ROOT="$(dirname "$SCRIPT_DIR")"
CIRCUITS_DIR="$PROJECT_ROOT/circom_circuits"

echo "🔧 BlindSchnorrMultiSigner Circuit Setup"
echo "========================================="

# Check prerequisites
check_prereqs() {
    echo "📋 Checking prerequisites..."
    
    # Standard circom (for BN254/BJB circuits)
    if ! command -v circom &> /dev/null; then
        echo "❌ circom not found."
        echo "   Install: git clone https://github.com/iden3/circom && cd circom && cargo install --path circom"
        exit 1
    fi
    echo "   ✅ circom: $(circom --version) (for BJB/BN254)"
    
    # circom-secq (for secq256k1 circuits) - REQUIRED for BMuSig2-secp256k1
    if ! command -v circom-secq &> /dev/null; then
        echo "⚠️  circom-secq not found. Required for BMuSig2-secp256k1."
        echo "   Install:"
        echo "     git clone https://github.com/DanTehrani/circom-secq"
        echo "     cd circom-secq && cargo build --release"
        echo "     sudo cp target/release/circom /usr/local/bin/circom-secq"
        HAVE_CIRCOM_SECQ=false
    else
        echo "   ✅ circom-secq: $(circom-secq --version) (for secq256k1)"
        HAVE_CIRCOM_SECQ=true
    fi
    
    if ! command -v npm &> /dev/null; then
        echo "❌ npm not found. Install Node.js 18+"
        exit 1
    fi
    echo "   ✅ npm: $(npm --version)"
    
    if ! command -v cargo &> /dev/null; then
        echo "❌ cargo not found. Install Rust"
        exit 1
    fi
    echo "   ✅ cargo: $(cargo --version | head -1)"
}

# Install circomlib via git clone
install_circomlib() {
    echo ""
    echo "📦 Installing circomlib..."
    
    CIRCOMLIB_DIR="$CIRCUITS_DIR/circomlib"
    
    if [ -d "$CIRCOMLIB_DIR/circuits" ] && [ -f "$CIRCOMLIB_DIR/circuits/poseidon.circom" ]; then
        echo "   ✅ circomlib already installed"
        # Still check if poseidon_secq files need to be copied
        if [ ! -f "$CIRCOMLIB_DIR/circuits/poseidon_secq.circom" ]; then
            copy_poseidon_secq
        fi
        return
    fi
    
    echo "   Cloning circomlib from https://github.com/iden3/circomlib.git..."
    git clone https://github.com/iden3/circomlib.git "$CIRCOMLIB_DIR" > /dev/null 2>&1
    
    # Copy poseidon_secq files
    copy_poseidon_secq
    
    echo "   ✅ circomlib installed to $CIRCOMLIB_DIR"
}

# Copy poseidon_secq files for secq256k1 field (required for BMuSig2-secp256k1)
copy_poseidon_secq() {
    CIRCOMLIB_DIR="$CIRCUITS_DIR/circomlib"
    
    # Try multiple locations for poseidon_secq files
    SECQ_SOURCES=(
        "$CIRCUITS_DIR"
    )
    
    for SOURCE in "${SECQ_SOURCES[@]}"; do
        if [ -f "$SOURCE/poseidon_constants_secq.circom" ]; then
            cp "$SOURCE/poseidon_constants_secq.circom" "$CIRCOMLIB_DIR/circuits/"
            echo "   📋 Copied poseidon_constants_secq.circom from $SOURCE"
            break
        fi
    done
    
    for SOURCE in "${SECQ_SOURCES[@]}"; do
        if [ -f "$SOURCE/poseidon_secq.circom" ]; then
            cp "$SOURCE/poseidon_secq.circom" "$CIRCOMLIB_DIR/circuits/"
            echo "   📋 Copied poseidon_secq.circom from $SOURCE"
            break
        fi
    done
    
    # Verify files exist
    if [ ! -f "$CIRCOMLIB_DIR/circuits/poseidon_secq.circom" ]; then
        echo "   ⚠️  poseidon_secq.circom not found. BMuSig2-secp256k1 circuit may not compile."
        echo "      Please manually copy poseidon_secq.circom and poseidon_constants_secq.circom to:"
        echo "      $CIRCOMLIB_DIR/circuits/"
    fi
}

# Compile BMuSig2 secp256k1 circuit (requires circom-secq)
compile_secp256k1() {
    echo ""
    echo "🔨 Compiling BMuSig2 secp256k1 circuit (secq256k1 field)..."
    
    if [ "$HAVE_CIRCOM_SECQ" != "true" ]; then
        echo "   ⏭️  Skipping - circom-secq not installed"
        return
    fi
    
    CIRCUIT_DIR="$CIRCUITS_DIR/BMuSig2_secp256k1"
    BUILD_DIR="$CIRCUIT_DIR/build"
    
    if [ -f "$BUILD_DIR/bmusig2_secp256k1.r1cs" ] && [ "$FORCE" != "true" ]; then
        echo "   ⏭️  Already compiled. Use --force to recompile."
        return
    fi
    
    mkdir -p "$BUILD_DIR"
    cd "$CIRCUIT_DIR"
    
    echo "   Compiling bmusig2_secp256k1.circom with circom-secq..."
    circom-secq --prime secq256k1 bmusig2_secp256k1.circom \
        --r1cs --wasm --sym \
        -o build/ \
        -l "$CIRCUITS_DIR"
    
    echo "   ✅ Compiled to $BUILD_DIR"
    echo "      - bmusig2_secp256k1.r1cs (secq256k1 field)"
    echo "      - bmusig2_secp256k1_js/"
}

# Compile BMuSig2 BJB circuit (standard circom for BN254)
compile_bjb() {
    echo ""
    echo "🔨 Compiling BMuSig2 BJB circuit (BN254 field)..."
    
    CIRCUIT_DIR="$CIRCUITS_DIR/BMuSig2_bjb"
    BUILD_DIR="$CIRCUIT_DIR/build"
    
    if [ -f "$BUILD_DIR/bmusig2_bjb.r1cs" ] && [ "$FORCE" != "true" ]; then
        echo "   ⏭️  Already compiled. Use --force to recompile."
        return
    fi
    
    mkdir -p "$BUILD_DIR"
    cd "$CIRCUIT_DIR"
    
    echo "   Compiling bmusig2_bjb.circom with standard circom..."
    circom bmusig2_bjb.circom \
        --r1cs --wasm --sym \
        -o build/ \
        -l "$CIRCUITS_DIR"
    
    echo "   ✅ Compiled to $BUILD_DIR"
    echo "      - bmusig2_bjb.r1cs (BN254 field)"
    echo "      - bmusig2_bjb_js/"
}

# Build Rust workspace
build_rust() {
    echo ""
    echo "🦀 Building Rust workspace..."
    cd "$PROJECT_ROOT"
    cargo build --release 2>&1 | tail -5
    echo "   ✅ Rust build complete"
}

# Install Foundry dependencies
setup_foundry() {
    echo ""
    echo "🔨 Setting up Foundry contracts..."
    
    cd "$PROJECT_ROOT/contracts"
    
    if [ ! -d "lib/forge-std" ]; then
        if command -v forge &> /dev/null; then
            forge install foundry-rs/forge-std --no-commit 2>/dev/null || true
            echo "   ✅ forge-std installed"
        else
            echo "   ⚠️  Foundry not found, skipping. Install from https://getfoundry.sh/"
        fi
    else
        echo "   ✅ Foundry libs already installed"
    fi
}

# Main
main() {
    FORCE=false
    HAVE_CIRCOM_SECQ=false
    
    if [[ "$1" == "--force" ]]; then
        FORCE=true
        # Remove existing build directories
        rm -rf "$CIRCUITS_DIR/BMuSig2_secp256k1/build"
        rm -rf "$CIRCUITS_DIR/BMuSig2_bjb/build"
        rm -rf "$CIRCUITS_DIR/circomlib"
    fi
    
    check_prereqs
    install_circomlib
    compile_secp256k1
    compile_bjb
    build_rust
    setup_foundry
    
    echo ""
    echo "========================================="
    echo "✅ Setup complete!"
    echo ""
    echo "Run E2E tests:"
    echo "  cargo run --bin snowblind_e2e --release"
    echo "  cargo run --bin snowblind_optimized_e2e --release"
    echo "  cargo run --bin bmusig2_e2e --release"
    echo "  cargo run --bin bmusig2_optimized_e2e --release"
}

main "$@"
