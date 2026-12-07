// BJB_BMuSig2 blinded-nonce core (revised BMuSig2 construction)
//
// Proves, for nu in {2, 4} nonces, the relation R_BMuSig2 of the revised paper:
//
//   statement: X, R_1..R_nu, b, c, (C0, Cmsg), ek
//   witness:   rho, witness[n]   (m = Poseidon(witness);
//                                 alpha_1..alpha_nu, beta derived from ek^rho)
//
//   R'_1 := R_1 + alpha_1*G + beta*X,   R'_t := R_t + alpha_t*G   (t >= 2)
//   b    == H_non(X, R'_1, ..., R'_nu, m)
//   R'   := R'_1 + b*R'_2 + ... + b^(nu-1)*R'_nu   (= R + alpha*G + beta*X)
//   c    == H_sig(R'.x, X.x, m) + beta  mod q,  c < q
//   C0   == rho*G,  Cmsg == m + msg_blind
//
// The unblinded R = sum b^(t-1) R_t is NOT a public input: the circuit never
// needs it, and the former dummy constraint did not tie it to anything. The
// signers and the user recompute R from R_1..R_nu and b when they need it.
//
// Blinding factors (FW-style KEM, as in the original implementation):
//   S      := rho*ek
//   kappa  := Poseidon(S.x, S.y)
//   o[0..2] := PoseidonEx(kappa, 0),  o[3..5] := PoseidonEx(kappa, 1)
//   alpha_t := o[t-1] (t = 1..nu),  beta := o[nu],  msg_blind := o[nu+1]
//
// R' is computed by Horner's rule with the public scalar b, so the powers of b
// are taken modulo the Baby Jubjub subgroup order q (matching the signers, who
// use (b mod q)^(t-1)).  The circuit never needs alpha = sum alpha_t b^(t-1).
//
// The mod-q check is exact (ReduceModQ + AddModQ); it replaces the former
// verify_c_mod_q, which checked hash + beta - c - k*q == 0 in the BN254 field
// with a prover-chosen k and therefore accepted values that wrap around r.

pragma circom 2.1.6;

include "../circomlib/circuits/babyjub.circom";
include "../circomlib/circuits/escalarmulany.circom";
include "../circomlib/circuits/escalarmulfix.circom";
include "../circomlib/circuits/bitify.circom";
include "../circomlib/circuits/comparators.circom";
include "../circomlib/circuits/poseidon.circom";

// Order q of the Baby Jubjub prime-order subgroup (251 bits).
function BJB_ORDER() {
    return 2736030358979909402780800718157159386076813972158567259200215660948447373041;
}

// Reduce a BN254 field element modulo q:
//   in = out + j*q  over the integers,  0 <= out < q,  0 <= j <= 7.
// Since 7q < r < 8q, the decomposition is made unique by also requiring
// out < r - 7q when j == 7 (otherwise out + 7q could wrap around r).
template ReduceModQ() {
    signal input in;
    signal output out;

    var q = BJB_ORDER();
    // r - 7q, with r the BN254 scalar field modulus
    var top = 2736030358979909402780800718157159386010666595306063529296694559936676884330;

    signal j;
    j <-- in \ q;
    out <-- in % q;

    component jBits = Num2Bits(3);
    jBits.in <== j;

    component outBits = Num2Bits(252);
    outBits.in <== out;
    component lt = LessThan(252);
    lt.in[0] <== out;
    lt.in[1] <== q;
    lt.out === 1;

    component jIsTop = IsEqual();
    jIsTop.in[0] <== j;
    jIsTop.in[1] <== 7;
    component ltTop = LessThan(252);
    ltTop.in[0] <== out;
    ltTop.in[1] <== top;
    jIsTop.out * (1 - ltTop.out) === 0;

    in === out + j * q;
}

// c == (a + b) mod q  for a, b already reduced (< q); enforces c < q.
template AddModQ() {
    signal input a;
    signal input b;
    signal input c;

    var q = BJB_ORDER();
    signal e;
    e <-- (a + b >= q) ? 1 : 0;
    e * (e - 1) === 0;
    c === a + b - e * q;

    component cBits = Num2Bits(252);
    cBits.in <== c;
    component lt = LessThan(252);
    lt.in[0] <== c;
    lt.in[1] <== q;
    lt.out === 1;
}

// Chained Poseidon(2): h_1 = P(in[0], in[1]), h_k = P(h_{k-1}, in[k]).
// For N = 7 / N = 11 this equals PoseidonSponge7 / PoseidonSponge11.
template BJBPoseidonChain(N) {
    signal input in[N];
    signal output out;

    component h[N - 1];
    h[0] = Poseidon(2);
    h[0].inputs[0] <== in[0];
    h[0].inputs[1] <== in[1];
    for (var k = 1; k < N - 1; k++) {
        h[k] = Poseidon(2);
        h[k].inputs[0] <== h[k - 1].out;
        h[k].inputs[1] <== in[k + 1];
    }
    out <== h[N - 2].out;
}

// Six pseudorandom outputs from the KEM key S = rho*ek.
template BJBDeriveBlinding() {
    signal input Sx;
    signal input Sy;
    signal output out[6];

    component kappa = Poseidon(2);
    kappa.inputs[0] <== Sx;
    kappa.inputs[1] <== Sy;

    component p0 = PoseidonEx(2, 3);
    p0.initialState <== 0;
    p0.inputs[0] <== kappa.out;
    p0.inputs[1] <== 0;

    component p1 = PoseidonEx(2, 3);
    p1.initialState <== 0;
    p1.inputs[0] <== kappa.out;
    p1.inputs[1] <== 1;

    for (var i = 0; i < 3; i++) {
        out[i] <== p0.out[i];
        out[i + 3] <== p1.out[i];
    }
}

template BJB_BMuSig2_BlindCore(NU, n) {
    // PUBLIC
    signal input X[2];
    signal input Rs[NU][2];     // unblinded aggregated nonces R_1..R_nu
    signal input b;
    signal input c;
    signal input Cmsg;
    signal input C0[2];
    signal input ek[2];

    // PRIVATE
    signal input rho;
    signal input witness[n];

    var i;
    var t;
    var base[2] = [5299619240641551281634865583518297030282874472190772894086521144482721001553,
            16950150798460657717958625567821834550301663161624707787222815936182638968203];

    // ---- STEP 1: message m = Poseidon(witness)
    component hashWitness = Poseidon(n);
    for (i = 0; i < n; i++) {
        hashWitness.inputs[i] <== witness[i];
    }
    signal msg;
    msg <== hashWitness.out;

    // ---- STEP 2: ElGamal KEM  C0 = rho*G,  S = rho*ek
    component n2b_rho = Num2Bits(251);
    n2b_rho.in <== rho;

    component ek_rho = EscalarMulAny(251);
    ek_rho.p[0] <== ek[0];
    ek_rho.p[1] <== ek[1];
    for (i = 0; i < 251; i++) {
        n2b_rho.out[i] ==> ek_rho.e[i];
    }

    component g_pow_rho = EscalarMulFix(251, base);
    for (i = 0; i < 251; i++) {
        n2b_rho.out[i] ==> g_pow_rho.e[i];
    }
    C0[0] === g_pow_rho.out[0];
    C0[1] === g_pow_rho.out[1];

    // ---- STEP 3: blinding factors and encrypted message
    component blind = BJBDeriveBlinding();
    blind.Sx <== ek_rho.out[0];
    blind.Sy <== ek_rho.out[1];

    signal alpha[NU];
    for (t = 0; t < NU; t++) {
        alpha[t] <== blind.out[t];
    }
    signal beta;
    beta <== blind.out[NU];
    signal msg_blind;
    msg_blind <== blind.out[NU + 1];

    Cmsg === msg + msg_blind;

    // ---- STEP 4: alpha_t*G and beta*X  (strict bit decompositions)
    component n2b_alpha[NU];
    component alphaG[NU];
    for (t = 0; t < NU; t++) {
        n2b_alpha[t] = Num2Bits_strict();
        n2b_alpha[t].in <== alpha[t];
        alphaG[t] = EscalarMulFix(254, base);
        for (i = 0; i < 254; i++) {
            n2b_alpha[t].out[i] ==> alphaG[t].e[i];
        }
    }

    component n2b_beta = Num2Bits_strict();
    n2b_beta.in <== beta;
    component betaX = EscalarMulAny(254);
    betaX.p[0] <== X[0];
    betaX.p[1] <== X[1];
    for (i = 0; i < 254; i++) {
        n2b_beta.out[i] ==> betaX.e[i];
    }

    // ---- STEP 5: blinded nonces R'_t
    signal Rb[NU][2];
    component addAlpha[NU];
    for (t = 0; t < NU; t++) {
        addAlpha[t] = BabyAdd();
        addAlpha[t].x1 <== Rs[t][0];
        addAlpha[t].y1 <== Rs[t][1];
        addAlpha[t].x2 <== alphaG[t].out[0];
        addAlpha[t].y2 <== alphaG[t].out[1];
    }
    component addBeta = BabyAdd();
    addBeta.x1 <== addAlpha[0].xout;
    addBeta.y1 <== addAlpha[0].yout;
    addBeta.x2 <== betaX.out[0];
    addBeta.y2 <== betaX.out[1];

    Rb[0][0] <== addBeta.xout;
    Rb[0][1] <== addBeta.yout;
    for (t = 1; t < NU; t++) {
        Rb[t][0] <== addAlpha[t].xout;
        Rb[t][1] <== addAlpha[t].yout;
    }

    // ---- STEP 6: b == H_non(X, R'_1, ..., R'_nu, m)
    component hashB = BJBPoseidonChain(2 * NU + 3);
    hashB.in[0] <== X[0];
    hashB.in[1] <== X[1];
    for (t = 0; t < NU; t++) {
        hashB.in[2 + 2 * t] <== Rb[t][0];
        hashB.in[3 + 2 * t] <== Rb[t][1];
    }
    hashB.in[2 * NU + 2] <== msg;
    b === hashB.out;

    // ---- STEP 7: R' = R'_1 + b*(R'_2 + b*(... + b*R'_nu))  (Horner)
    component n2b_b = Num2Bits_strict();
    n2b_b.in <== b;

    component bMul[NU - 1];
    component hAdd[NU - 1];
    for (var j = 0; j < NU - 1; j++) {
        bMul[j] = EscalarMulAny(254);
        if (j == 0) {
            bMul[j].p[0] <== Rb[NU - 1][0];
            bMul[j].p[1] <== Rb[NU - 1][1];
        } else {
            bMul[j].p[0] <== hAdd[j - 1].xout;
            bMul[j].p[1] <== hAdd[j - 1].yout;
        }
        for (i = 0; i < 254; i++) {
            n2b_b.out[i] ==> bMul[j].e[i];
        }
        hAdd[j] = BabyAdd();
        hAdd[j].x1 <== Rb[NU - 2 - j][0];
        hAdd[j].y1 <== Rb[NU - 2 - j][1];
        hAdd[j].x2 <== bMul[j].out[0];
        hAdd[j].y2 <== bMul[j].out[1];
    }
    signal Rprime[2];
    Rprime[0] <== hAdd[NU - 2].xout;
    Rprime[1] <== hAdd[NU - 2].yout;

    // ---- STEP 8: c == H_sig(R'.x, X.x, m) + beta  mod q
    component hash = Poseidon(3);
    hash.inputs[0] <== Rprime[0];
    hash.inputs[1] <== X[0];
    hash.inputs[2] <== msg;

    component hashQ = ReduceModQ();
    hashQ.in <== hash.out;
    component betaQ = ReduceModQ();
    betaQ.in <== beta;

    component addC = AddModQ();
    addC.a <== hashQ.out;
    addC.b <== betaQ.out;
    addC.c <== c;
}
