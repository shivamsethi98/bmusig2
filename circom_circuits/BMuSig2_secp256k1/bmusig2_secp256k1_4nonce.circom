// BMuSig2: 4-Nonce Blind Multi-Signature NIZK Circuit (secp256k1 / Spartan)
//
// Revised blinded-nonce construction. The circuit proves
//   R'_1 = R_1 + alpha_1*G + beta*X,  R'_t = R_t + alpha_t*G  (t >= 2)
//   b    = H_non(X, R'_1, ..., R'_4, m)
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

// Poseidon Sponge for hashing 11 field elements using only t=3 (2-input) Poseidon
// Inputs: X[0], X[1], R1[0], R1[1], R2[0], R2[1], R3[0], R3[1], R4[0], R4[1], msg
template PoseidonSponge11() {
    signal input in[11];
    signal output out;

    // Sponge construction: chain Poseidon(2) calls
    component h1 = Poseidon();
    h1.inputs[0] <== in[0];
    h1.inputs[1] <== in[1];

    component h2 = Poseidon();
    h2.inputs[0] <== h1.out;
    h2.inputs[1] <== in[2];

    component h3 = Poseidon();
    h3.inputs[0] <== h2.out;
    h3.inputs[1] <== in[3];

    component h4 = Poseidon();
    h4.inputs[0] <== h3.out;
    h4.inputs[1] <== in[4];

    component h5 = Poseidon();
    h5.inputs[0] <== h4.out;
    h5.inputs[1] <== in[5];

    component h6 = Poseidon();
    h6.inputs[0] <== h5.out;
    h6.inputs[1] <== in[6];

    component h7 = Poseidon();
    h7.inputs[0] <== h6.out;
    h7.inputs[1] <== in[7];

    component h8 = Poseidon();
    h8.inputs[0] <== h7.out;
    h8.inputs[1] <== in[8];

    component h9 = Poseidon();
    h9.inputs[0] <== h8.out;
    h9.inputs[1] <== in[9];

    component h10 = Poseidon();
    h10.inputs[0] <== h9.out;
    h10.inputs[1] <== in[10];

    out <== h10.out;
}

template BMuSig2_4Nonce(n) {
    // Revised blinded-nonce construction (4 nonces).
    // Thin wrapper that keeps the input names used by schemes/bmusig_spartan/nizk.rs
    // and forwards everything to BMuSig2_BlindCore (bmusig2_secp256k1_blind_core.circom).

    // PUBLIC INPUTS
    signal input X[2];
    signal input R1[2];
    signal input R2[2];
    signal input R3[2];
    signal input R4[2];
    signal input b;             // b = H_non(X, R'_1, ..., R'_4, m)
    signal input c;
    signal input Cmsg;
    signal input C0[2];
    signal input ek[2];

    // PRIVATE INPUTS
    signal input rho;
    signal input witness[n];

    component core = BMuSig2_BlindCore(4, n);
    core.X[0] <== X[0];
    core.X[1] <== X[1];
    core.Rs[0][0] <== R1[0];
    core.Rs[0][1] <== R1[1];
    core.Rs[1][0] <== R2[0];
    core.Rs[1][1] <== R2[1];
    core.Rs[2][0] <== R3[0];
    core.Rs[2][1] <== R3[1];
    core.Rs[3][0] <== R4[0];
    core.Rs[3][1] <== R4[1];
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
// Public inputs: X[2], R1[2], R2[2], R3[2], R4[2], b, c, C0[2], Cmsg, ek[2]
// Count: 2+2+2+2+2+1+1+2+1+2 = 17 elements
// Private inputs: rho, witness[1]
component main {public [X, R1, R2, R3, R4, b, c, C0, Cmsg, ek]} = BMuSig2_4Nonce(1);
