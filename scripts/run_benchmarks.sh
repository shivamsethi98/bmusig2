#!/bin/bash
# Benchmark runner for all schemes with scaling signer counts
# Outputs: benchmark_results.csv (sizes/timing) and gas_results.csv (on-chain costs)

set -e

SIGNERS="1,3,5,7,10,15,20"
TRIALS=3
OUTPUT_DIR="results"
TIMESTAMP=$(date +%Y%m%d_%H%M%S)

mkdir -p "$OUTPUT_DIR"

echo "=== Blind Signature Scheme Benchmarks ==="
echo "Signers: $SIGNERS"
echo "Trials: $TRIALS"
echo ""

# Build release
echo "Building release..."
cargo build --release -p eval 2>/dev/null

# Run all schemes (sizes + timing)
echo ""
echo "Running size/timing benchmarks..."
./target/release/benchmark \
    --scheme all \
    --signers "$SIGNERS" \
    --trials "$TRIALS" \
    --output "$OUTPUT_DIR/benchmark_${TIMESTAMP}.csv"

echo ""
echo "Results saved to: $OUTPUT_DIR/benchmark_${TIMESTAMP}.csv"

# Run gas benchmarks (requires Anvil)
echo ""
echo "Running gas benchmarks (requires Anvil)..."
if command -v anvil &> /dev/null; then
    ./target/release/gas_benchmark \
        --signers "$SIGNERS" \
        --output "$OUTPUT_DIR/gas_${TIMESTAMP}.csv"
    echo "Gas results saved to: $OUTPUT_DIR/gas_${TIMESTAMP}.csv"
else
    echo "⚠️  Anvil not found, skipping gas benchmarks"
    echo "   Install with: curl -L https://foundry.paradigm.xyz | bash && foundryup"
fi

echo ""
echo "=== Summary ==="
if command -v column &> /dev/null; then
    echo "Size/Timing:"
    head -10 "$OUTPUT_DIR/benchmark_${TIMESTAMP}.csv" | column -t -s,
else
    head -10 "$OUTPUT_DIR/benchmark_${TIMESTAMP}.csv"
fi
