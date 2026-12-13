# Updated evaluation numbers for BMuSig2 (ν = 4, blinded nonces)

Measured 13 December 2026. Final. A and B are timed the same way (PR 7).

## Setup (same as Section 5 of the paper)

- Machine: Intel Xeon W-2133 (3.60 GHz, 6 cores / 12 threads), the workstation named in the paper. It now has 62 GiB RAM and runs Omarchy Linux; the paper text says 32 GiB and Linux Mint 22.2.
- Rust 1.88, circom 2.2.3, circom-secq 2.1.2, Arkworks 0.5, Foundry 1.3.0.
- Cargo debug profile, 4 nonces, averages over 10 trials.

## Table 3: NIZK performance of BMuSig2 (A/B)

| Metric | BMuSig2 (A) | BMuSig2 (B) |
|---|---|---|
| No. of constraints | 44,036 | 131,072 |
| Proof generation time | 7.79 s | 70.94 s |
| Proof verification time | 49.3 ms | 2.87 s |
| Proof size (compressed) | 128 B | 27,395 B |

B has 126,985 constraints before Spartan pads to 2^17. "≈7× fewer constraints" in the text becomes ≈3×.

## Table 4: Token and verification key sizes

Unchanged.

## Table 5: Communication overhead for token issuance

Unchanged.

| Scheme | Round | U→S: G | U→S: Z_q | U→S: π | S→U: G | S→U: Z_q | Bytes exchanged | Total |
|---|---|---|---|---|---|---|---|---|
| BMuSig2 | 1 | 1 | 1 | 0 | 4 | 0 | 352 | 704 + π |
| | 2 | 4 | 2 | 1 | 0 | 1 | 352 + π | |

Compressed: 416 + π bytes for A (π = 128 B), 425 + π bytes for B (π = 27,395 B).

## Table 6: Execution times for issuance and verification of a single token issued by 8 issuers

| Metric | BMuSig2 (A) | BMuSig2 (B) | BM_SB |
|---|---|---|---|
| Issuance | 14.09 s | 131.92 s | 0.079 s |
| Verification | 4.51 ms | 3.22 ms | 14.60 ms |
| Token size (compressed) | 64 B | 65 B | 97 B |

Verification and token size are unchanged from the paper.

## Fig. 4: Issuance time versus number of issuers

Proof generation covers computing the witness and proving. Issuance covers the user loading the circuit, proof generation, and proof verification by all issuers.

| Issuers | BMuSig2 (A) | BMuSig2 (B) | BM_SB |
|---|---|---|---|
| 1 | 13.76 s | 109.92 s | 15.5 ms |
| 2 | 13.68 s | 112.29 s | 22.6 ms |
| 4 | 14.05 s | 119.10 s | 44.5 ms |
| 8 | 14.09 s | 131.92 s | 78.6 ms |
| 16 | 14.55 s | 152.37 s | 170.4 ms |
| 32 | 15.21 s | 197.96 s | 328.5 ms |
| 64 | 17.07 s | 289.09 s | 608.6 ms |

## Figs. 5 and 6

Unchanged (verification time and gas).
