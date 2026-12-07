// BMuSig2 (secp256k1 / Spartan) blinded-nonce core (revised BMuSig2 construction)
//
// Proves, for nu in {2, 4} nonces, the relation R_BMuSig2 of the revised paper:
//
//   statement: X, R_1..R_nu, b, c, (C0, Cmsg), ek
//   witness:   rho, witness[n]   (m = SHA256(witness);
//                                 alpha_1..alpha_nu, beta derived from ek^rho)
//
//   R'_1 := R_1 + alpha_1*G + beta*X,   R'_t := R_t + alpha_t*G   (t >= 2)
//   b    == H_non(X, R'_1, ..., R'_nu, m)              (Poseidon chain)
//   R'   := sum_t b^(t-1) * R'_t                       (= R + alpha*G + beta*X)
//   c    == SHA256(R'.x || X.x || m) + beta  mod q
//   C0   == rho*G,  Cmsg == m + msg_blind
//
// Blinding factors (FW-style KEM, as in the original implementation):
//   S      := rho*ek
//   kappa  := Poseidon(S.x, S.y)
//   o[0..2] := PoseidonEx(kappa, 0),  o[3..5] := PoseidonEx(kappa, 1)
//   alpha_t := o[t-1] (t = 1..nu),  beta := o[nu],  msg_blind := o[nu+1]
//
// As in the original circuits, the powers b^2, b^3 are computed in the native
// circuit field; the Rust code (compute_b_powers) uses the same convention.
//
// Templates referenced from the including file: add_mod_q.

pragma circom 2.1.2;

include "../circomlib/circuits/poseidon_secq.circom";
include "../circomlib/circuits/sha256/sha256.circom";
include "../circomlib/circuits/bitify.circom";
include "../secp256k1/mul.circom";

// Chained Poseidon: h_1 = P(in[0], in[1]), h_k = P(h_{k-1}, in[k]).
// For N = 7 / N = 11 this equals PoseidonSponge7 / PoseidonSponge11.
template SecpPoseidonChain(N) {
    signal input in[N];
    signal output out;

    component h[N - 1];
    h[0] = Poseidon();
    h[0].inputs[0] <== in[0];
    h[0].inputs[1] <== in[1];
    for (var k = 1; k < N - 1; k++) {
        h[k] = Poseidon();
        h[k].inputs[0] <== h[k - 1].out;
        h[k].inputs[1] <== in[k + 1];
    }
    out <== h[N - 2].out;
}

// Six pseudorandom outputs from the KEM key S = rho*ek.
template SecpDeriveBlinding() {
    signal input Sx;
    signal input Sy;
    signal output out[6];

    component kappa = Poseidon();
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

template BMuSig2_BlindCore(NU, n) {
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

    var bitLength = 256;
    var i;
    var t;
    var G[2] = [
        65485170049033141755572552932091555440395722142984193594072873483228125624049,
        73163377763031141032501259779738441094247887834941211187427503803434828368457
    ];

    // ---- STEP 1: message m = SHA256(witness)
    component hashWitness = Sha256(bitLength * n);
    component witnessBits[n];
    for (i = 0; i < n; i++) {
        witnessBits[i] = Num2Bits(bitLength);
        witness[i] ==> witnessBits[i].in;
        for (var j = 0; j < bitLength; j++) {
            witnessBits[i].out[j] ==> hashWitness.in[i * bitLength + j];
        }
    }
    component hashVal = Bits2Num(bitLength);
    for (var j = 0; j < bitLength; j++) {
        hashVal.in[j] <== hashWitness.out[j];
    }
    signal msg;
    msg <== hashVal.out;

    // ---- STEP 2: ElGamal KEM  C0 = rho*G,  S = rho*ek
    component ek_rho = Secp256k1Mul();
    ek_rho.scalar <== rho;
    ek_rho.xP <== ek[0];
    ek_rho.yP <== ek[1];

    component g_pow_rho = Secp256k1Mul();
    g_pow_rho.scalar <== rho;
    g_pow_rho.xP <== G[0];
    g_pow_rho.yP <== G[1];

    C0[0] === g_pow_rho.outX;
    C0[1] === g_pow_rho.outY;

    // ---- STEP 3: blinding factors and encrypted message
    component blind = SecpDeriveBlinding();
    blind.Sx <== ek_rho.outX;
    blind.Sy <== ek_rho.outY;

    signal alpha[NU];
    for (t = 0; t < NU; t++) {
        alpha[t] <== blind.out[t];
    }
    signal beta;
    beta <== blind.out[NU];
    signal msg_blind;
    msg_blind <== blind.out[NU + 1];

    Cmsg === msg + msg_blind;

    // ---- STEP 4: blinded nonces R'_1 = R_1 + alpha_1 G + beta X, R'_t = R_t + alpha_t G
    component alphaG[NU];
    component addAlpha[NU];
    for (t = 0; t < NU; t++) {
        alphaG[t] = Secp256k1Mul();
        alphaG[t].scalar <== alpha[t];
        alphaG[t].xP <== G[0];
        alphaG[t].yP <== G[1];

        addAlpha[t] = Secp256k1AddComplete();
        addAlpha[t].xP <== Rs[t][0];
        addAlpha[t].yP <== Rs[t][1];
        addAlpha[t].xQ <== alphaG[t].outX;
        addAlpha[t].yQ <== alphaG[t].outY;
    }

    component betaX = Secp256k1Mul();
    betaX.scalar <== beta;
    betaX.xP <== X[0];
    betaX.yP <== X[1];

    component addBeta = Secp256k1AddComplete();
    addBeta.xP <== addAlpha[0].outX;
    addBeta.yP <== addAlpha[0].outY;
    addBeta.xQ <== betaX.outX;
    addBeta.yQ <== betaX.outY;

    signal Rb[NU][2];
    Rb[0][0] <== addBeta.outX;
    Rb[0][1] <== addBeta.outY;
    for (t = 1; t < NU; t++) {
        Rb[t][0] <== addAlpha[t].outX;
        Rb[t][1] <== addAlpha[t].outY;
    }

    // ---- STEP 5: b == H_non(X, R'_1, ..., R'_nu, m)
    component hashB = SecpPoseidonChain(2 * NU + 3);
    hashB.in[0] <== X[0];
    hashB.in[1] <== X[1];
    for (t = 0; t < NU; t++) {
        hashB.in[2 + 2 * t] <== Rb[t][0];
        hashB.in[3 + 2 * t] <== Rb[t][1];
    }
    hashB.in[2 * NU + 2] <== msg;
    b === hashB.out;

    // ---- STEP 6: R' = R'_1 + b R'_2 + b^2 R'_3 + ... (powers in the native field)
    signal bpow[NU];
    bpow[0] <== 1;
    for (t = 1; t < NU; t++) {
        bpow[t] <== bpow[t - 1] * b;
    }

    component bMul[NU - 1];
    component accAdd[NU - 1];
    for (t = 1; t < NU; t++) {
        bMul[t - 1] = Secp256k1Mul();
        bMul[t - 1].scalar <== bpow[t];
        bMul[t - 1].xP <== Rb[t][0];
        bMul[t - 1].yP <== Rb[t][1];

        accAdd[t - 1] = Secp256k1AddComplete();
        if (t == 1) {
            accAdd[t - 1].xP <== Rb[0][0];
            accAdd[t - 1].yP <== Rb[0][1];
        } else {
            accAdd[t - 1].xP <== accAdd[t - 2].outX;
            accAdd[t - 1].yP <== accAdd[t - 2].outY;
        }
        accAdd[t - 1].xQ <== bMul[t - 1].outX;
        accAdd[t - 1].yQ <== bMul[t - 1].outY;
    }
    signal Rprime[2];
    Rprime[0] <== accAdd[NU - 2].outX;
    Rprime[1] <== accAdd[NU - 2].outY;

    // ---- STEP 7: c == SHA256(R'.x || X.x || m) + beta  mod q
    component hash = Sha256(bitLength * 3);

    component Rbits = Num2Bits(bitLength);
    Rprime[0] ==> Rbits.in;
    for (i = 0; i < bitLength; i++) {
        Rbits.out[i] ==> hash.in[i];
    }
    component Xbits = Num2Bits(bitLength);
    X[0] ==> Xbits.in;
    for (i = 0; i < bitLength; i++) {
        Xbits.out[i] ==> hash.in[bitLength + i];
    }
    component msgbits = Num2Bits(bitLength);
    msg ==> msgbits.in;
    for (i = 0; i < bitLength; i++) {
        msgbits.out[i] ==> hash.in[(bitLength * 2) + i];
    }

    component shaOutputAsNumber = Bits2Num(bitLength);
    for (i = 0; i < bitLength; i++) {
        hash.out[i] ==> shaOutputAsNumber.in[i];
    }

    component addModq = add_mod_q(64, 4);
    addModq.a <== shaOutputAsNumber.out;
    addModq.b <== beta;

    c === addModq.c;
}
