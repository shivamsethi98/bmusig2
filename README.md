## Schemes

| Scheme                      | Curve       | Proof System | On-chain Verification       | Nonce Variants |
| --------------------------- | ----------- | ------------ | --------------------------- | -------------- |
| **BM_SB (Snowblind)** | secp256k1   | None         | O(n) - ecrecover per signer | 2              |
| **BMuSig2 (Spartan)** | secp256k1   | Spartan NIZK | O(1) - constant             | 2 or 4         |
| **BMuSig2 (BJB)**     | Baby Jubjub | Groth16      | O(1) - constant             | 2 or 4         |

Both BMuSig2 schemes use **ν = 4 nonces by default** (the variant fixed by the ν = 4 implementation specification, the paper's OMUF-secure variant). The 2-nonce variant is still available by passing `2` as the optional nonce-count argument of the e2e binaries.

### Revised construction (blinded nonce coefficient)

The implementation follows the revised BMuSig2 construction, in which the nonce coefficient `b` is computed from **blinded** aggregated nonces, so that a signer cannot recompute `b` from a final signature and link it to its session. For `nu` nonces (2 or 4):

```
setup:          ek = hash-to-curve(tag)          (system parameter; nobody holds dk)
user, round 1:  rho random;  S = rho*ek;  C0 = rho*G;  Cmsg = m + msg_blind
                kappa = Poseidon(S.x, S.y)
                o[0..3] = PoseidonEx(kappa, 0),  o[3..6] = PoseidonEx(kappa, 1)
                alpha_t = o[t-1] (t = 1..nu),  beta = o[nu],  msg_blind = o[nu+1]
                send C = (C0, Cmsg)
signer, round 1: store C, THEN sample r_{i,1..nu} and send R_{i,t} = r_{i,t}*G
user, round 2:  R_t   = sum_j R_{j,t}                         (aggregated nonces)
                R'_1  = R_1 + alpha_1*G + beta*X,  R'_t = R_t + alpha_t*G  (t >= 2)
                b     = H_non(X, R'_1, ..., R'_nu, m)
                R     = sum_t b^(t-1) R_t                     (what the signers use)
                R'    = sum_t b^(t-1) R'_t  (= R + alpha*G + beta*X)
                alpha = sum_t b^(t-1) alpha_t
                c     = H_sig(R', X, m) + beta
                send (R_1..R_nu, b, c, pi)                    (no public inputs)
signer, round 2: take the session (nonces + stored C) out of its state;
                build theta = (X, R_1..R_nu, b, c, C, ek) from its OWN X, ek and
                the stored C; reject unless pi verifies for theta;
                s_i = c*a_i*x_i + sum_t r_{i,t} b^(t-1)
user, finish:   s = sum_i s_i;  check s*G = R + c*X;  s' = s + alpha
                signature (R', s')                            (plain Schnorr under X)
```

The NIZK proves: `C0 = rho*G`, `Cmsg = m + msg_blind`, `b = H_non(X, R'_1..R'_nu, m)` and `c = H_sig(R', X, m) + beta mod q`, where the blinding factors are derived from `rho*ek` inside the circuit. The circuit logic is in `circom_circuits/BMuSig2_bjb/bmusig2_bjb_blind_core.circom` and `circom_circuits/BMuSig2_secp256k1/bmusig2_secp256k1_blind_core.circom`; the `bmusig2_*.circom` / `bmusig2_*_4nonce.circom` files are thin wrappers that keep the input names used by the Rust code. The on-chain verifier is unchanged.

Protocol rules implemented by the signers (`schemes/*/protocol.rs`):

- **Commitment first.** The first message carries `C = (C0, Cmsg)`; a signer stores it before it generates nonces and refuses a request without it.
- **The signer builds the statement.** The second message carries only `R_1..R_nu`, `b`, `c` and the proof. `X`, `ek` and `C` come from the signer's own state.
- **Single-use sessions.** The first second-round request consumes the session and its nonces, whether or not it is accepted. A second request for the same session is rejected.
- **No decryption key.** `ek` is a setup parameter derived by hashing to the curve (`setup_encryption_key()` in each scheme crate).
- **User-side check.** The user checks `s*G = R + c*X` before unblinding.

Arithmetic conventions shared by Rust and the circuits:

- `R'` is computed by Horner's rule with the scalar `b`, so powers of `b` are taken modulo the group order (both instantiations). Rust: `compute_b_powers` (Spartan, in `Fr`) and `combine_nonces` (BJB).
- `c = H_sig(...) + beta` is reduced modulo the group order exactly, and `c` must be the canonical representative (`c < q`). Circuits: `AddModN` (secp256k1), `ReduceModQ` + `AddModQ` (BJB).
- BJB public inputs, in order: `X, R1, R2, [R3, R4,] b, c, Cmsg, C0, ek` (13 or 17 field elements). The unblinded `R` is no longer a public input; signers and the user recompute it. There is no `k_hint` witness any more.
- secp256k1 public inputs, in order: `X, R1, R2, [R3, R4,] b, c, Cmsg, C0, ek` (13 or 17 field elements, unchanged).
- `circom_circuits/secp256k1/mul.circom` now constrains the scalar decomposition in `Kay()` (it was assigned with `<--` only).

The circuits changed, so previously generated R1CS/WASM files, proving keys and proofs are not compatible: recompile all four circuits (step 2 below).

> **Benchmarks:** the circuits are larger than in the previous version (nu extra fixed-base multiplications `alpha_t*G`, and `R'` is now computed from the blinded nonces). Constraint counts, proving times and proof sizes reported earlier must be re-measured.

## Security Notes

Fixes carried over from the earlier `security_fixes` commit (ca910fa, branches `4variant` / `interview`) that still apply to the ν = 4 construction:

- **Groth16 setup.** Proving and verifying keys come from the one-time setup in `init_circuit*`. `prove()` used to generate fresh parameters for every proof and `verify()` preferred the key from the most recent `prove()` call, which hands the prover the simulation trapdoor and lets it "prove" false statements. Both now use only the setup keys. The benchmark still runs that setup in-process; a deployment needs a trusted or subversion-zero-knowledge setup (FW24 §5.1).
- **Spartan initialization race.** Concurrent `init_circuit*` callers no longer fail when another thread wins the race to set the loaded R1CS.

The other items of that commit are already covered by the ν = 4 code: commit-before-nonces, a signer-built statement, single-use sessions, a hash-to-curve `ek`, independent blinding values and the constrained `Kay()` decomposition. Its masked nonce coefficient (`b = H_non + gamma`) is not ported: the ν = 4 specification hashes the blinded nonces instead.

Known limitations: signatures are Schnorr over secp256k1 but not BIP340-compatible (non-standard generator, untagged challenge hash, no even-y handling, custom key aggregation). The code is a research prototype and has not been audited.

## Requirements

### Rust

```bash
# Install Cargo/Rust (if you don't already have it)
curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs | sh
source "$HOME/.cargo/env"

# Requires Rust 1.88 (in case want to change to wasmer, default is wasmtime for witness generation in spartan)
rustup install 1.88
rustup default 1.88
# Or use the rust-toolchain file (automatic)
```

### Circom (for BMuSig2)

```bash
# Standard circom (for BJB/BN254 circuits)
git clone https://github.com/iden3/circom
cd circom && cargo install --path circom

# circom-secq (for secp256k1/Spartan circuits)
git clone https://github.com/DanTehrani/circom-secq
cd circom-secq && cargo build --release
sudo cp target/release/circom /usr/local/bin/circom-secq


design and inspiration adapted from (https://github.com/mottla/Blind-Schnorr-Signatures)
```

### Foundry (for Solidity contracts)

```bash
curl -L https://foundry.paradigm.xyz | bash
foundryup
```

## Setup

### 1. Install circomlib

```bash
cd circom_circuits
git clone https://github.com/iden3/circomlib.git
# Pinned: includes the November 2026 EscalarMulFix/EscalarMulAny edge-case fixes.
# Constraint counts are unchanged (28,550 / 44,036 for the BJB circuits).
git -C circomlib checkout 8852c3bc91e3ede890f2143f36457b25302abce2

# Copy secq256k1 Poseidon files into circomlib (used by Spartan/secp256k1 circuits)
cp -f poseidon_secq.circom poseidon_constants_secq.circom circomlib/circuits/

cd ..
```

### 2. Compile Circom circuits

```bash
# These commands compile circuits into the exact `circom_circuits/**/build/` paths
# that the Rust code expects (see `schemes/*/nizk.rs`).

# --- 2-nonce circuits (needed only when the nonce count 2 is selected) ---

# BMuSig2 BJB (Baby Jubjub - BN254 field)
mkdir -p circom_circuits/BMuSig2_bjb/build
circom circom_circuits/BMuSig2_bjb/bmusig2_bjb.circom \
	--r1cs --wasm --sym \
	-o circom_circuits/BMuSig2_bjb/build \
	-l circom_circuits

# BMuSig2 Spartan (secp256k1 scalar field / secq256k1) - requires circom-secq
mkdir -p circom_circuits/BMuSig2_secp256k1/build
circom-secq --prime secq256k1 circom_circuits/BMuSig2_secp256k1/bmusig2_secp256k1.circom \
	--r1cs --wasm --sym \
	-o circom_circuits/BMuSig2_secp256k1/build \
	-l circom_circuits

# --- 4-nonce circuits (the default, nu = 4) ---

mkdir -p circom_circuits/BMuSig2_bjb/build_4nonce
circom circom_circuits/BMuSig2_bjb/bmusig2_bjb_4nonce.circom \
	--r1cs --wasm --sym \
	-o circom_circuits/BMuSig2_bjb/build_4nonce \
	-l circom_circuits

mkdir -p circom_circuits/BMuSig2_secp256k1/build_4nonce
circom-secq --prime secq256k1 circom_circuits/BMuSig2_secp256k1/bmusig2_secp256k1_4nonce.circom \
	--r1cs --wasm --sym \
	-o circom_circuits/BMuSig2_secp256k1/build_4nonce \
	-l circom_circuits
```

### 3. Build Rust workspace

```bash
cargo build --release
```

### 4. Build Solidity contracts

```bash
cd contracts
forge install
forge build
cd ..
```

## Running Benchmarks

Benchmark note: the earlier reported timing numbers in this project were collected from unoptimized Rust binaries using Cargo's default debug profile, i.e. `cargo run` without `--release`. This matters a lot for Spartan in particular: `--release` enables LLVM optimizations and can reduce proof generation time by roughly an order of magnitude versus debug mode. For consistency with previously reported results, use debug mode for all schemes when reproducing those numbers; use `--release` only when measuring optimized implementation performance.

### End-to-End Tests

Paper-consistent / unoptimized timings (debug profile):

```bash
# Snowblind (BM_SB) - n signers, t trials
cargo run --bin e2e_snowblind -- <signers> <trials>

# BMuSig2 Spartan - n signers, t trials, optional nonce count (4 or 2, default 4)
cargo run --bin e2e_spartan -- <signers> <trials> [nonces]

# BMuSig2 BJB (Groth16) - n signers, t trials, optional nonce count (4 or 2, default 4)
cargo run --bin e2e_bjb -- <signers> <trials> [nonces]
```

Optimized timings (release profile):

```bash
# Snowblind (BM_SB) - n signers, t trials
cargo run --bin e2e_snowblind --release -- <signers> <trials>

# BMuSig2 Spartan - n signers, t trials, optional nonce count (4 or 2, default 4)
cargo run --bin e2e_spartan --release -- <signers> <trials> [nonces]

# BMuSig2 BJB (Groth16) - n signers, t trials, optional nonce count (4 or 2, default 4)
cargo run --bin e2e_bjb --release -- <signers> <trials> [nonces]
```

### Example

Debug-profile examples matching the earlier reported timing methodology:

```bash
# 10 signers, 3 trials (4-nonce default)
cargo run --bin e2e_snowblind -- 10 3
cargo run --bin e2e_spartan -- 10 3
cargo run --bin e2e_bjb -- 10 3

# 3 signers, 1 trial, 2-nonce variant
cargo run --bin e2e_spartan -- 3 1 2
cargo run --bin e2e_bjb -- 3 1 2
```

Optimized examples:

```bash
# 10 signers, 3 trials (4-nonce default)
cargo run --bin e2e_snowblind --release -- 10 3
cargo run --bin e2e_spartan --release -- 10 3
cargo run --bin e2e_bjb --release -- 10 3

# 3 signers, 1 trial, 2-nonce variant
cargo run --bin e2e_spartan --release -- 3 1 2
cargo run --bin e2e_bjb --release -- 3 1 2
```

### Tests

```bash
# Protocol tests that need no compiled circuit. In place of the NIZK they use a
# native check of the proved relation (`check_relation_native`) on the statement
# that the signer built: honest runs for nu = 2 and 4, per-signer partial
# signature check, and negative tests (wrong b, wrong c, changed C, second
# Sign_2 on the same session, wrong ek, bad aggregate response).
cargo test -p bjb_bmusig2 -p bmusig_spartan

# End-to-end with the real proofs (need the compiled circuits from step 2)
cargo test --release -p bjb_bmusig2 -- --ignored test_protocol_with_nizk --test-threads 1
cargo test --release -p bmusig_spartan -- --ignored test_bmusig2_nizk_flow --test-threads 1
```

## Audit, December 2026

A review of the ν = 4 code (circuits, both protocol crates, the Solidity verifier and dependencies) led to these changes:

- **Spartan verifier hardening.** `nizk::verify` treats a panic inside the Spartan verifier as a rejected proof (the vendored verifier uses `assert_eq!` on prover-controlled values) and bounds the size of a deserialized proof, so a malformed proof cannot crash a signer or make it allocate without limit.
- **Message length (Spartan).** Messages longer than 32 bytes are rejected instead of silently truncated. Truncation made all messages with the same first 32 bytes share one signature. Hash long messages first.
- **Public-key validation.** Signers and the user reject key sets that contain an invalid, identity or (BJB) small-order key, or that do not contain the signer's own key.
- **Key-aggregation domain tag (BJB).** The key-aggregation hash starts from a tag instead of 0, because the same Poseidon(3) also computes the signature challenge. Aggregated keys therefore differ from earlier versions.
- **On-chain verifier.** `BMuSig2Verifier.sol` rejects `s' = 0`, `s' >= n` (signature malleability) and points `R'`, `X` that are not on the curve. This adds a few hundred gas per verification.
- **Dependencies.** `Cargo.lock` is updated to the newest versions that build with Rust 1.88, and circomlib is pinned (step 1 of Setup).

Still open (not fixed here):

- `wasmtime` 8.0.1 (Spartan witness generation) and some transitive dependencies of `ethers` have open RustSec advisories. They run only trusted, locally compiled inputs in this benchmark; a deployment should move to current versions.
- The Groth16 setup runs in-process. A deployment needs a setup ceremony, and blindness against a setup run by the signers needs a subversion-zero-knowledge argument.
- arkworks scalar arithmetic is not constant-time, so a signer's key and nonces are exposed to timing side channels.
- A signer keeps one open session; a new first-round request discards the previous one.
- The on-chain verifier takes `X` from the caller. A contract that uses it must compare `X` with the key it expects.
- The secp256k1 circuit uses `Num2Bits(256)` in a 256-bit field for hash inputs; the decomposition is not unique for values below 2^32 + 977, which the prover reaches with negligible probability.

## Project Structure

```
├── schemes/
│   ├── bm_sb/          # BM_SB (Snowblind) implementation
│   ├── bmusig_spartan/ # BMuSig2 with Spartan NIZK (secp256k1)
│   └── bjb_bmusig2/    # BMuSig2 with Groth16 (Baby Jubjub)
├── contracts/          # Solidity verifiers
│   └── src/
│       ├── SnowblindVerifier.sol
│       └── BMuSig2Verifier.sol
├── eval/
│   └── src/bin/        # E2E benchmarks
├── circom_circuits/    # Circom circuit definitions
│   ├── BMuSig2_secp256k1/  # 2-nonce + 4-nonce secp256k1 circuits
│   ├── BMuSig2_bjb/        # 2-nonce + 4-nonce BJB circuits
│   ├── secp256k1/          # Shared EC arithmetic templates (add, double, mul)
│   └── circomlib/          # (clone here)
├── spartan-ecdsa/      # Spartan prover/verifier (cloned from https://github.com/personaelabs/spartan-ecdsa; used locally with minor compatibility changes for our scheme)
└── common/             # Shared traits
```
