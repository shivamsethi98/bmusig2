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
// HELPER TEMPLATES
// ============================================================================

template SplitIntoChunks(bits, chunks) {
    signal input in;
    signal output out[chunks];

    out[0] <-- in % (1 << bits);
    var a = (in \ (1 << bits));
    for (var i = 1; i < chunks; i++) {
        out[i] <-- a % (1 << bits);
        a = (a \ (1 << bits));
    }

    var sum = out[0];
    for (var i = 1; i < chunks; i++) {
        sum = sum + out[i] * (1 << (bits * i));
    }
    in === sum;
}

template add_mod_q(n, k) {
    signal input a;
    signal input b;
    signal output c;

    component splittA = SplitIntoChunks(n, k);
    splittA.in <== a;

    component splittB = SplitIntoChunks(n, k);
    splittB.in <== b;

    component qChunks = SplitIntoChunks(n, k);
    qChunks.in <== 115792089237316195423570985008687907852837564279074904382605163141518161494337;

    component big_add = BigAddModP(n, k);
    for (var i = 0; i < k; i++) {
        big_add.a[i] <== splittA.out[i];
        big_add.b[i] <== splittB.out[i];
        big_add.p[i] <== qChunks.out[i];
    }

    var sum = big_add.out[0];
    for (var i = 1; i < k; i++) {
        sum = sum + big_add.out[i] * (1 << (n * i));
    }

    c <== sum;
}

template BigLessThan(n, k) {
    signal input a[k];
    signal input b[k];
    signal output out;

    component lt[k];
    component eq[k];
    for (var i = 0; i < k; i++) {
        lt[i] = LessThan(n);
        lt[i].in[0] <== a[i];
        lt[i].in[1] <== b[i];
        eq[i] = IsEqual();
        eq[i].in[0] <== a[i];
        eq[i].in[1] <== b[i];
    }

    component ors[k - 1];
    component ands[k - 1];
    component eq_ands[k - 1];

    for (var i = k - 2; i >= 0; i--) {
        ands[i] = AND();
        eq_ands[i] = AND();
        ors[i] = OR();

        if (i == k - 2) {
            ands[i].a <== eq[k - 1].out;
            ands[i].b <== lt[k - 2].out;
            eq_ands[i].a <== eq[k - 1].out;
            eq_ands[i].b <== eq[k - 2].out;
            ors[i].a <== lt[k - 1].out;
            ors[i].b <== ands[i].out;
        } else {
            ands[i].a <== eq_ands[i + 1].out;
            ands[i].b <== lt[i].out;
            eq_ands[i].a <== eq_ands[i + 1].out;
            eq_ands[i].b <== eq[i].out;
            ors[i].a <== ors[i + 1].out;
            ors[i].b <== ands[i].out;
        }
    }
    out <== ors[0].out;
}

template BigAddModP(n, k) {
    signal input a[k];
    signal input b[k];
    signal input p[k];
    signal output out[k];

    component big_add = BigAdd(n, k);
    for (var i = 0; i < k; i++) {
        big_add.a[i] <== a[i];
        big_add.b[i] <== b[i];
    }

    component lt = BigLessThan(n, k + 1);
    for (var i1 = 0; i1 < k; i1++) {
        lt.a[i1] <== p[i1];
        lt.b[i1] <== big_add.out[i1];
    }
    lt.a[k] <== 0;
    lt.b[k] <== big_add.out[k];

    component big_sub = BigSub(n, k);
    for (var i = 0; i < k; i++) {
        big_sub.a[i] <== big_add.out[i];
        big_sub.b[i] <== p[i];
    }

    for (var idx = 0; idx < k; idx++) {
        out[idx] <-- 1 * (big_add.out[idx] * (1 - lt.out) + big_sub.out[idx] * lt.out);
    }
}

template BigAdd(n, k) {
    assert(n <= 252);
    signal input a[k];
    signal input b[k];
    signal output out[k + 1];

    component unit0 = ModSum(n);
    unit0.a <== a[0];
    unit0.b <== b[0];
    out[0] <== unit0.sum;

    component unit[k - 1];
    for (var i = 1; i < k; i++) {
        unit[i - 1] = ModSumThree(n);
        unit[i - 1].a <== a[i];
        unit[i - 1].b <== b[i];
        if (i == 1) {
            unit[i - 1].c <== unit0.carry;
        } else {
            unit[i - 1].c <== unit[i - 2].carry;
        }
        out[i] <== unit[i - 1].sum;
    }
    out[k] <== unit[k - 2].carry;
}

template ModSum(n) {
    assert(n <= 252);
    signal input a;
    signal input b;
    signal output sum;
    signal output carry;

    component n2b = Num2Bits(n + 1);
    n2b.in <== a + b;
    carry <== n2b.out[n];
    sum <== a + b - carry * (1 << n);
}

template ModSumThree(n) {
    assert(n + 2 <= 253);
    signal input a;
    signal input b;
    signal input c;
    signal output sum;
    signal output carry;

    component n2b = Num2Bits(n + 2);
    n2b.in <== a + b + c;
    carry <== n2b.out[n] + 2 * n2b.out[n + 1];
    sum <== a + b + c - carry * (1 << n);
}

template BigSub(n, k) {
    assert(n <= 252);
    signal input a[k];
    signal input b[k];
    signal output out[k];
    signal output underflow;

    component unit0 = ModSub(n);
    unit0.a <== a[0];
    unit0.b <== b[0];
    out[0] <== unit0.out;

    component unit[k - 1];
    for (var i = 1; i < k; i++) {
        unit[i - 1] = ModSubThree(n);
        unit[i - 1].a <== a[i];
        unit[i - 1].b <== b[i];
        if (i == 1) {
            unit[i - 1].c <== unit0.borrow;
        } else {
            unit[i - 1].c <== unit[i - 2].borrow;
        }
        out[i] <== unit[i - 1].out;
    }
    underflow <== unit[k - 2].borrow;
}

template ModSub(n) {
    assert(n <= 252);
    signal input a;
    signal input b;
    signal output out;
    signal output borrow;

    component lt = LessThan(n);
    lt.in[0] <== a;
    lt.in[1] <== b;
    borrow <== lt.out;
    out <== borrow * (1 << n) + a - b;
}

template ModSubThree(n) {
    assert(n + 2 <= 253);
    signal input a;
    signal input b;
    signal input c;
    assert(a - b - c + (1 << n) >= 0);
    signal output out;
    signal output borrow;

    signal b_plus_c;
    b_plus_c <== b + c;

    component lt = LessThan(n + 1);
    lt.in[0] <== a;
    lt.in[1] <== b_plus_c;
    borrow <== lt.out;
    out <== borrow * (1 << n) + a - b_plus_c;
}

// ============================================================================
// MAIN COMPONENT
// ============================================================================
// Public inputs: X[2], R1[2], R2[2], R3[2], R4[2], b, c, C0[2], Cmsg, ek[2]
// Count: 2+2+2+2+2+1+1+2+1+2 = 17 elements
// Private inputs: rho, witness[1]
component main {public [X, R1, R2, R3, R4, b, c, C0, Cmsg, ek]} = BMuSig2_4Nonce(1);
