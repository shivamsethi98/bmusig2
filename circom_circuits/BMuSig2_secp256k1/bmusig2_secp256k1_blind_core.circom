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
//   c    == SHA256(R'.x || X.x || m) + beta  mod q,  c < q
//   C0   == rho*G,  Cmsg == m + msg_blind
//
// Blinding factors (FW-style KEM, as in the original implementation):
//   S      := rho*ek
//   kappa  := Poseidon(S.x, S.y)
//   o[0..2] := PoseidonEx(kappa, 0),  o[3..5] := PoseidonEx(kappa, 1)
//   alpha_t := o[t-1] (t = 1..nu),  beta := o[nu],  msg_blind := o[nu+1]
//
// R' is computed by Horner's rule with the public scalar b, so every step
// multiplies by (b mod n) and the powers of b are taken modulo the group order n,
// exactly as the signers do (Rust: compute_b_powers works in Fr).
//
// "mod q" above is the secp256k1 group order n. The check is exact: AddModN
// constrains D + beta == c + k*n over the integers with c < n.

pragma circom 2.1.2;

include "../circomlib/circuits/poseidon_secq.circom";
include "../circomlib/circuits/sha256/sha256.circom";
include "../circomlib/circuits/bitify.circom";
include "../circomlib/circuits/comparators.circom";
include "../secp256k1/mul.circom";

// Asserts that the 256-bit little-endian value `in` is < chi * 2^128 + clo.
template AssertBits256LessThan(chi, clo) {
    signal input in[256];

    var lo = 0;
    var hi = 0;
    for (var i = 0; i < 128; i++) {
        lo += in[i] * (2 ** i);
        hi += in[128 + i] * (2 ** i);
    }

    component hiLt = LessThan(129);
    hiLt.in[0] <== hi;
    hiLt.in[1] <== chi;
    component hiEq = IsEqual();
    hiEq.in[0] <== hi;
    hiEq.in[1] <== chi;
    component loLt = LessThan(129);
    loLt.in[0] <== lo;
    loLt.in[1] <== clo;

    // (hi < chi) or (hi == chi and lo < clo); the two cases are exclusive
    signal eqAndLo;
    eqAndLo <== hiEq.out * loLt.out;
    hiLt.out + eqAndLo === 1;
}

// Constrains  D + beta == c + k*n  over the integers with k in {0, 1, 2} and
// c < n, i.e. c == (D + beta) mod n, where n is the secp256k1 group order.
//   dBits: 256-bit little-endian decomposition of D (the SHA-256 digest as an integer)
//   beta:  field element, used as the integer in [0, p)
// Replaces the former add_mod_q, whose BigAddModP output was assigned with `<--`
// and never constrained.
template AddModN() {
    signal input dBits[256];
    signal input beta;
    signal input c;

    // n = 0xfffffffffffffffffffffffffffffffebaaedce6af48a03bbfd25e8cd0364141
    var nl[4] = [13822214165235122497, 13451932020343611451, 18446744073709551614, 18446744073709551615];
    var n_hi = 340282366920938463463374607431768211454;
    var n_lo = 248144347276217270074328348468568277313;
    // p = 2^256 - 2^32 - 977
    var p_hi = 340282366920938463463374607431768211455;
    var p_lo = 340282366920938463463374607427473243183;

    // canonical decompositions: beta < p (a field element), c < n
    component betaBits = Num2Bits(256);
    betaBits.in <== beta;
    component betaCanon = AssertBits256LessThan(p_hi, p_lo);
    component cBits = Num2Bits(256);
    cBits.in <== c;
    component cCanon = AssertBits256LessThan(n_hi, n_lo);
    for (var i = 0; i < 256; i++) {
        betaCanon.in[i] <== betaBits.out[i];
        cCanon.in[i] <== cBits.out[i];
    }

    signal dl[4];
    signal bl[4];
    signal cl[4];
    for (var i = 0; i < 4; i++) {
        var accD = 0;
        var accB = 0;
        var accC = 0;
        for (var j = 0; j < 64; j++) {
            accD += dBits[64 * i + j] * (2 ** j);
            accB += betaBits.out[64 * i + j] * (2 ** j);
            accC += cBits.out[64 * i + j] * (2 ** j);
        }
        dl[i] <== accD;
        bl[i] <== accB;
        cl[i] <== accC;
    }

    // k in {0, 1, 2}   (D + beta < 2^256 + p < 3n)
    // Witness hint: the k for which d + beta - c - k*n == 0 over the integers
    // (64-bit limbs with carries; defaults to 2). The constraints below do not
    // rely on how k is found.
    var kHint = 2;
    for (var kk = 1; kk >= 0; kk--) {
        var hc = 0;
        var holds = 1;
        for (var i = 0; i < 4; i++) {
            var v = dl[i] + bl[i] - cl[i] - kk * nl[i] + hc + 4 * (2 ** 64);
            if (v % (2 ** 64) != 0) {
                holds = 0;
            }
            hc = (v \ (2 ** 64)) - 4;
        }
        if (holds == 1 && hc == 0) {
            kHint = kk;
        }
    }
    signal k;
    k <-- kHint;
    signal k01;
    k01 <== k * (k - 1);
    k01 * (k - 2) === 0;

    // limb-wise carry chain; carries are in [-4, 3] (offset by 4 and range-checked)
    signal carryOff[3];
    component carryRange[3];
    for (var i = 0; i < 3; i++) {
        var prev = 0;
        if (i > 0) {
            prev = carryOff[i - 1] - 4;
        }
        carryOff[i] <-- (dl[i] + bl[i] - cl[i] - k * nl[i] + prev + 4 * (2 ** 64)) \ (2 ** 64);
        carryRange[i] = Num2Bits(3);
        carryRange[i].in <== carryOff[i];
        dl[i] + bl[i] - cl[i] - k * nl[i] + prev === (carryOff[i] - 4) * (2 ** 64);
    }
    dl[3] + bl[3] - cl[3] - k * nl[3] + (carryOff[2] - 4) === 0;
}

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

    // ---- STEP 6: R' = R'_1 + b*(R'_2 + b*(... + b*R'_nu))  (Horner, public scalar b)
    // Secp256k1Mul multiplies by (scalar mod n), so the powers of b are taken
    // modulo the group order n, as the signers do.
    component bMul[NU - 1];
    component hAdd[NU - 1];
    for (var j = 0; j < NU - 1; j++) {
        bMul[j] = Secp256k1Mul();
        bMul[j].scalar <== b;
        if (j == 0) {
            bMul[j].xP <== Rb[NU - 1][0];
            bMul[j].yP <== Rb[NU - 1][1];
        } else {
            bMul[j].xP <== hAdd[j - 1].outX;
            bMul[j].yP <== hAdd[j - 1].outY;
        }
        hAdd[j] = Secp256k1AddComplete();
        hAdd[j].xP <== Rb[NU - 2 - j][0];
        hAdd[j].yP <== Rb[NU - 2 - j][1];
        hAdd[j].xQ <== bMul[j].outX;
        hAdd[j].yQ <== bMul[j].outY;
    }
    signal Rprime[2];
    Rprime[0] <== hAdd[NU - 2].outX;
    Rprime[1] <== hAdd[NU - 2].outY;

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

    // D = sum hash.out[i] * 2^i  (same bit order as the former Bits2Num)
    component addC = AddModN();
    for (i = 0; i < bitLength; i++) {
        addC.dBits[i] <== hash.out[i];
    }
    addC.beta <== beta;
    addC.c <== c;
}
