// BMuSig2: 2-Nonce Blind Multi-Signature NIZK Circuit (secp256k1 / Spartan)
//
// Revised blinded-nonce construction. The circuit proves
//   R'_1 = R_1 + alpha_1*G + beta*X,  R'_t = R_t + alpha_t*G  (t >= 2)
//   b    = H_non(X, R'_1, ..., R'_2, m)
//   R'   = sum_t b^(t-1) R'_t
//   c    = H_sig(R', X, m) + beta  mod q
//   C0   = rho*G,  Cmsg = m + msg_blind,  (alpha_t, beta, msg_blind) derived from rho*ek
// All logic lives in bmusig2_secp256k1_blind_core.circom.
//
// Requires: https://github.com/personaelabs/spartan-ecdsa
// circom with secq256k1 scalar field support

pragma circom 2.1.2;

// Use secq256k1 Poseidon (t=3 only, proper constants for this field)
include "../circomlib/circuits/poseidon_secq.circom";
include "../circomlib/circuits/comparators.circom";
include "../circomlib/circuits/multiplexer.circom";
include "../circomlib/circuits/sha256/sha256.circom";
include "../secp256k1/mul.circom";
include "../circomlib/circuits/bitify.circom";
include "../circomlib/circuits/gates.circom";
include "bmusig2_secp256k1_blind_core.circom";

// Poseidon Sponge for hashing 7 field elements using only t=3 (2-input) Poseidon
// This is needed because secq256k1 Poseidon only has constants for t=3
template PoseidonSponge7() {
    signal input in[7];  // X[0], X[1], R1[0], R1[1], R2[0], R2[1], msg
    signal output out;
    
    // Sponge construction: chain Poseidon(2) calls
    // Each call absorbs 2 elements, using previous output as part of input
    
    // Round 1: hash(in[0], in[1]) -> state1
    component h1 = Poseidon();
    h1.inputs[0] <== in[0];
    h1.inputs[1] <== in[1];
    
    // Round 2: hash(state1, in[2]) -> state2
    component h2 = Poseidon();
    h2.inputs[0] <== h1.out;
    h2.inputs[1] <== in[2];
    
    // Round 3: hash(state2, in[3]) -> state3
    component h3 = Poseidon();
    h3.inputs[0] <== h2.out;
    h3.inputs[1] <== in[3];
    
    // Round 4: hash(state3, in[4]) -> state4
    component h4 = Poseidon();
    h4.inputs[0] <== h3.out;
    h4.inputs[1] <== in[4];
    
    // Round 5: hash(state4, in[5]) -> state5
    component h5 = Poseidon();
    h5.inputs[0] <== h4.out;
    h5.inputs[1] <== in[5];
    
    // Round 6: hash(state5, in[6]) -> final output
    component h6 = Poseidon();
    h6.inputs[0] <== h5.out;
    h6.inputs[1] <== in[6];
    
    out <== h6.out;
}

template BMuSig2(n) {
    // Revised blinded-nonce construction (2 nonces).
    // Thin wrapper that keeps the input names used by schemes/bmusig_spartan/nizk.rs
    // and forwards everything to BMuSig2_BlindCore (bmusig2_secp256k1_blind_core.circom).

    // PUBLIC INPUTS
    signal input X[2];
    signal input R1[2];
    signal input R2[2];
    signal input b;             // b = H_non(X, R'_1, ..., R'_2, m)
    signal input c;
    signal input Cmsg;
    signal input C0[2];
    signal input ek[2];

    // PRIVATE INPUTS
    signal input rho;
    signal input witness[n];

    component core = BMuSig2_BlindCore(2, n);
    core.X[0] <== X[0];
    core.X[1] <== X[1];
    core.Rs[0][0] <== R1[0];
    core.Rs[0][1] <== R1[1];
    core.Rs[1][0] <== R2[0];
    core.Rs[1][1] <== R2[1];
    core.b <== b;
    core.c <== c;
    core.Cmsg <== Cmsg;
    core.C0[0] <== C0[0];
    core.C0[1] <== C0[1];
    core.ek[0] <== ek[0];
    core.ek[1] <== ek[1];
    core.rho <== rho;
    for (var i = 0; i < n; i++) {
        core.witness[i] <== witness[i];
    }
}

// ============================================================================
// MAIN COMPONENT
// ============================================================================
// Public inputs: X[2], R1[2], R2[2], b, c, C0[2], Cmsg, ek[2]
// Count: 2+2+2+1+1+2+1+2 = 13 elements
// Private inputs: rho, witness[1]
component main {public [X, R1, R2, b, c, C0, Cmsg, ek]} = BMuSig2(1);
