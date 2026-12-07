// BJB_BMuSig2: 4-Nonce Blind Multi-Signature NIZK Circuit for Baby Jubjub
//
// Revised blinded-nonce construction. The circuit proves
//   R'_1 = R_1 + alpha_1*G + beta*X,  R'_t = R_t + alpha_t*G  (t >= 2)
//   b    = H_non(X, R'_1, ..., R'_4, m)
//   R'   = sum_t b^(t-1) R'_t
//   c    = H_sig(R', X, m) + beta  mod q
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


template SplitIntoChunks(bits,chuncks) {
    signal input in;
    signal output out[chuncks];

    out[0] <-- in % (1 << bits);
    var a = (in \ (1 << bits)) ;
    for (var i = 1; i < chuncks; i++) {
        out[i] <-- a % (1 << bits);
        a = (a \ (1 << bits)) ;
    }
    var sum  = out[0] ;
    for (var i = 1; i < chuncks; i++) {
        sum = sum+  out[i]* (1 << (bits*i));
    }
    in === sum;
}

// FIXED: Verify c = (hash_out + beta) mod q
template verify_c_mod_q() {
    signal input hash_out;
    signal input beta;
    signal input c;
    signal input k_hint;

    var q = 2736030358979909402780800718157159386076813972158567259200215660948447373041;

    component k_range = Num2Bits(4);
    k_range.in <== k_hint;

    signal q_minus_1_minus_c;
    q_minus_1_minus_c <== (q - 1) - c;
    component c_range = Num2Bits(252);
    c_range.in <== q_minus_1_minus_c;

    signal kq;
    kq <== k_hint * q;

    signal check;
    check <== hash_out + beta - c - kq;
    check === 0;
}

template BigLessThan(n, k){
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

template BigAddModP(n, k){
    signal input a[k];
    signal input b[k];
    signal input p[k];
    signal output out[k];

    component big_add = BigAdd(n, k);
    for (var i = 0; i < k; i++) {
        big_add.a[i] <== a[i];
        big_add.b[i] <== b[i];
    }

    component lt = BigLessThan(n,k+1);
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
        out[idx] <-- 1*(big_add.out[idx]*(1 - lt.out) +big_sub.out[idx]*lt.out);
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
    signal input R[2];          // R = sum b^(t-1) R_t (unblinded, recomputed by signers)
    signal input b;             // Nonce coefficient b = H_non(X, R'_1, ..., R'_4, m)
    signal input c;             // Blinded challenge
    signal input Cmsg;          // Encrypted message
    signal input C0[2];         // ElGamal C0 = rho*G
    signal input ek[2];         // Encryption public key

    // PRIVATE INPUTS
    signal input rho;           // Encryption randomness
    signal input witness[n];    // Message data, m = Poseidon(witness)
    signal input k_hint;        // Quotient for c = H + beta mod q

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
    core.R[0] <== R[0];
    core.R[1] <== R[1];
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
    core.k_hint <== k_hint;
}

// Public inputs: X, R1, R2, R3, R4, R, b, c, Cmsg, C0, ek
// Count: 19 field elements
component main {public [X, R1, R2, R3, R4, R, b, c, Cmsg, C0, ek]} = BJB_BMuSig2_4Nonce(1);
