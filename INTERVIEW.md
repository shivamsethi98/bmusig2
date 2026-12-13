# BMuSig2: Schnorr-Compatible Blind Multi-Signatures — interview guide

ACM AsiaCCS 2026 · IACR ePrint 2026/1888 · K. Bisht, K. A. Varshini, S. Sethi, M. Francis,
R. Kabaleeshwaran. I co-designed the scheme and wrote the whole implementation.

**In one sentence:** n signers jointly sign a message they can't see, can't link the result
to a signing session even if they all collude, and the output is a plain Schnorr signature
under one aggregated key, so existing Schnorr verifiers accept it unchanged.

## Run the demo (Linux; release binaries in `target/release`)

```bash
demo/demo.sh     # BM_SB baseline, then BMuSig2 Option A (Groth16), then Option B (Spartan)
# or individually:  ./target/release/e2e_bjb <signers> <trials> [2|4 nonces]
# rebuild:          cargo build --release -p eval   (needs circom circuits built; see README)
```

## Protocol (2 rounds, 4 moves)

1. **Round 1:** the user encrypts (commits to) the message and blinding values; signers send nonces.
2. **Round 2:** the user blinds each aggregated nonce, computes the nonce coefficient over the
   blinded nonces (ν = 4 by default), and sends it with the blinded challenge and a NIZK proof that
   both match the round-1 commitment; each signer builds the statement itself, verifies, then
   returns a partial signature.
3. The user unblinds and aggregates into one Schnorr signature (R, s).

Committing before seeing nonces + proving consistency stops ROS-style concurrent forgeries.

## Two instantiations

| | Option A | Option B |
| --- | --- | --- |
| Curve / hash | BabyJubJub / Poseidon | secp256k1 / SHA-256 |
| Proof system | Groth16 (trusted setup) | Spartan (transparent) |
| Constraints (ν = 4) | 44,036 | 131,072 (126,985 before padding) |
| Proving | 3.2 s | 72.6 s |
| Proof size | 128 B | ~27 KB |

8 issuers: verification 4.5 ms (A) / 3.2 ms (B) vs 14.6 ms for BM_SB; on-chain
verification ~97K gas for B regardless of signer count (ecrecover trick) vs ~529K for BM_SB.
Trade-off: issuance is slower (13.8 s / 95 s).

The timings above are from the earlier 2-nonce version; the ν = 4 numbers are in `BENCHMARKS.md`
once re-measured on main. Constraint counts are current.

## Code map

| Path | Role |
| --- | --- |
| `schemes/bjb_bmusig2`, `schemes/bmusig_spartan`, `schemes/bm_sb` | One crate per scheme |
| `circom_circuits/` | Consistency-proof circuits (2- and 4-nonce) |
| `contracts/src/` | Solidity verifiers; `EcrecoverEcMul.sol` checks scalar multiplications via `ecrecover` |
| `eval/` | End-to-end and gas benchmarks |
| `DEBUGGING_LOG.md` | Rust ↔ circuit mismatches solved (generator point, byte order, Poseidon constants) |

## Security fixes (see README "Security Notes" and "Audit, December 2026")

Nonce coefficient hashed over blinded nonces (fixes the blindness leak in the published
version; replaces the earlier masked coefficient), independent blinding values, NUMS encryption
key, one-time Groth16 setup, constrained circuit values, signer-built statement with single-use
sessions, key-set validation, hardened Spartan and on-chain verifiers. Limitations: not
BIP340-compatible yet; research prototype, reviewed internally but not externally audited.
