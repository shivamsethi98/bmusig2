// BJB_BMuSig2: 4-Nonce Blind Multi-Signature NIZK Circuit for Baby Jubjub
//
// Revised blinded-nonce construction. The circuit proves
//   R'_1 = R_1 + alpha_1*G + beta*X,  R'_t = R_t + alpha_t*G  (t >= 2)
//   b    = H_non(X, R'_1, ..., R'_4, m)
//   R'   = sum_t b^(t-1) R'_t
//   c    = H_sig(R', X, m) + beta  mod q   (exact: ReduceModQ + AddModQ)
//   C0   = rho*G,  Cmsg = m + msg_blind,  (alpha_t, beta, msg_blind) derived from rho*ek
// All logic lives in bmusig2_bjb_blind_core.circom.

pragma circom 2.1.6;

include "../circomlib/circuits/babyjub.circom";
include "../circomlib/circuits/escalarmulany.circom";
include "../circomlib/circuits/escalarmulfix.circom";
include "../circomlib/circuits/bitify.circom";
include "../circomlib/circuits/poseidon.circom";
include "../circomlib/circuits/comparators.circom";
include "../circomlib/circuits/gates.circom";
include "bmusig2_bjb_blind_core.circom";

// ============================================================================
// POSEIDON SPONGE FOR 11 ELEMENTS (for 4-nonce MuSig2 nonce coefficient)
// ============================================================================
template PoseidonSponge11() {
    signal input in[11];
    signal output out;

    component h1 = Poseidon(2);
    h1.inputs[0] <== in[0];
    h1.inputs[1] <== in[1];

    component h2 = Poseidon(2);
    h2.inputs[0] <== h1.out;
    h2.inputs[1] <== in[2];

    component h3 = Poseidon(2);
    h3.inputs[0] <== h2.out;
    h3.inputs[1] <== in[3];

    component h4 = Poseidon(2);
    h4.inputs[0] <== h3.out;
    h4.inputs[1] <== in[4];

    component h5 = Poseidon(2);
    h5.inputs[0] <== h4.out;
    h5.inputs[1] <== in[5];

    component h6 = Poseidon(2);
    h6.inputs[0] <== h5.out;
    h6.inputs[1] <== in[6];

    component h7 = Poseidon(2);
    h7.inputs[0] <== h6.out;
    h7.inputs[1] <== in[7];

    component h8 = Poseidon(2);
    h8.inputs[0] <== h7.out;
    h8.inputs[1] <== in[8];

    component h9 = Poseidon(2);
    h9.inputs[0] <== h8.out;
    h9.inputs[1] <== in[9];

    component h10 = Poseidon(2);
    h10.inputs[0] <== h9.out;
    h10.inputs[1] <== in[10];

    out <== h10.out;
}


// ============================================================================
// BJB BMuSig2 MAIN TEMPLATE (4 nonces) -- revised blinded-nonce construction
// ============================================================================
// Thin wrapper that keeps the input names used by schemes/bjb_bmusig2/nizk.rs and
// forwards everything to BJB_BMuSig2_BlindCore (see bmusig2_bjb_blind_core.circom).
template BJB_BMuSig2_4Nonce(n) {
    // PUBLIC INPUTS
    signal input X[2];          // Aggregated public key
    signal input R1[2];
    signal input R2[2];
    signal input R3[2];
    signal input R4[2];
    signal input b;             // Nonce coefficient b = H_non(X, R'_1, ..., R'_4, m)
    signal input c;             // Blinded challenge
    signal input Cmsg;          // Encrypted message
    signal input C0[2];         // ElGamal C0 = rho*G
    signal input ek[2];         // Encryption public key

    // PRIVATE INPUTS
    signal input rho;           // Encryption randomness
    signal input witness[n];    // Message data, m = Poseidon(witness)

    component core = BJB_BMuSig2_BlindCore(4, n);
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

// Public inputs (in this order): X, R1, R2, R3, R4, b, c, Cmsg, C0, ek
// Count: 17 field elements
// (must match BJBPublicInputs::to_vec in schemes/bjb_bmusig2/nizk.rs)
component main {public [X, R1, R2, R3, R4, b, c, Cmsg, C0, ek]} = BJB_BMuSig2_4Nonce(1);
