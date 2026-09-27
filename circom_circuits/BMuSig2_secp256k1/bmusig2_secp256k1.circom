// BMuSig2: Blind Multi-Signature NIZK Circuit
//
// This circuit proves the BMuSig2 relation RBMuSig2 (ePrint 2026/1888):
//   π = NIZK{(m, ρ, witness[n]):
//       C₀ = g^ρ                              // Knowledge of encryption randomness
//     ∧ (α, β, κ) = Poseidon(ek^ρ), γ = Poseidon_1(ek^ρ)  // DHIES key derivation
//     ∧ Cmsg = m + κ                          // Message encrypted correctly
//     ∧ b = H_non(X, R1, R2, m) + γ mod q     // Masked nonce coefficient
//     ∧ c = H(X, R', m) + β mod q             // Challenge binding
//   }
//
// Key difference from single-signer blind Schnorr:
//   - Public inputs include R1, R2, b (MuSig2 nonce structure)
//   - Circuit verifies the masked b = H_non(X, R1, R2, m) + gamma mod q
//   - R is computed inside circuit as R1 + b*R2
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
    // ========================================================================
    // PUBLIC INPUTS
    // ========================================================================
    // Aggregated public key (verifier checks this is a valid curve point)
    signal input X[2];
    
    // MuSig2 nonces: R1_agg and R2_agg (aggregated from all signers)
    signal input R1[2];
    signal input R2[2];
    
    // Nonce coefficient b (user claims b = H_non(X, R1, R2, m))
    signal input b;
    
    // Blinded challenge c (verifier checks c < q outside circuit)
    signal input c;
    
    // Encrypted message component
    signal input Cmsg;
    
    // ElGamal encryption: C0 = g^rho
    signal input C0[2];
    
    // Encryption public key
    signal input ek[2];

    // ========================================================================
    // PRIVATE INPUTS
    // ========================================================================
    signal input rho;           // Encryption randomness
    signal input witness[n];    // Transaction data (hashed to get message m)

    // ========================================================================
    // CONSTANTS
    // ========================================================================
    var bitLength = 256;
    
    // secp256k1 generator point G (on secq256k1 field)
    var G[2] = [
        65485170049033141755572552932091555440395722142984193594072873483228125624049,
        73163377763031141032501259779738441094247887834941211187427503803434828368457
    ]; 

    log("=== BMuSig2 NIZK Circuit ===");

    // ========================================================================
    // STEP 1: Hash witness to get message m = SHA256(witness)
    // ========================================================================
    log("Step 1: Hashing witness to get message m");
    
    component hashWitness = Sha256(bitLength * n);
    component witnessBits[n]; 
    
    for (var i = 0; i < n; i++) {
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
    
    var msg = hashVal.out;
    log("Message hash:", msg);



    log("Step 2: Verifying nonce coefficient b (Poseidon sponge)");
    
    component hashB = PoseidonSponge7();
    hashB.in[0] <== X[0];
    hashB.in[1] <== X[1];
    hashB.in[2] <== R1[0];
    hashB.in[3] <== R1[1];
    hashB.in[4] <== R2[0];
    hashB.in[5] <== R2[1];
    hashB.in[6] <== msg;
    
    log("Computed b:", hashB.out);
    log("Provided b:", b);
    // b is checked against the masked value after gamma is derived (Step 5).

    // ========================================================================
    // STEP 3: Compute effective nonce R = R1 + b * R2
    // ========================================================================
    log("Step 3: Computing R = R1 + b*R2");
    
    // Compute b * R2
    component bR2 = Secp256k1Mul();
    bR2.scalar <== b;
    bR2.xP <== R2[0];
    bR2.yP <== R2[1];
    
    // Compute R = R1 + b*R2
    component R_eff = Secp256k1AddComplete();
    R_eff.xP <== R1[0];
    R_eff.yP <== R1[1];
    R_eff.xQ <== bR2.outX;
    R_eff.yQ <== bR2.outY;
    
    log("Effective R.x:", R_eff.outX);
    log("Effective R.y:", R_eff.outY);

    // ========================================================================
    // STEP 4: Verify DHIES encryption (Anti-ROS commitment)
    // ========================================================================
    log("Step 4: DHIES encryption verification");
    
    // Compute shared secret S = ek^rho
    component ek_rho = Secp256k1Mul();
    ek_rho.scalar <== rho;
    ek_rho.xP <== ek[0];
    ek_rho.yP <== ek[1];

    // Verify C0 = g^rho (proof of knowledge of rho)
    component g_pow_rho = Secp256k1Mul();    
    g_pow_rho.scalar <== rho;
    g_pow_rho.xP <== G[0];
    g_pow_rho.yP <== G[1];
    
    log("Verifying C0 = g^rho");
    log("Computed C0.x:", g_pow_rho.outX);
    log("Computed C0.y:", g_pow_rho.outY);
    C0[0] === g_pow_rho.outX;
    C0[1] === g_pow_rho.outY;

    // ========================================================================
    // STEP 5: Derive blinding factors (alpha, beta, msg_blind) from shared secret
    // ========================================================================
    log("Step 5: Deriving blinding factors from H(ek^rho)");
    
    component pEx = PoseidonEx(2, 3);
    pEx.initialState <== 0;
    pEx.inputs[0] <== ek_rho.outX;
    pEx.inputs[1] <== ek_rho.outY;
    
    var alpha = pEx.out[0];
    var beta = pEx.out[1];  // distinct from msg_blind; reusing out[2] links sessions
    var msg_blind = pEx.out[2];
    
    log("alpha:", alpha);
    log("beta (out[2]):", beta);
    log("msg_blind (out[2]):", msg_blind);
    
    // Verify encrypted message: Cmsg = m + msg_blind
    log("Verifying Cmsg = m + msg_blind");
    log("Expected:", msg + msg_blind);
    log("Provided:", Cmsg);
    Cmsg === msg + msg_blind;

    // Nonce-coefficient mask gamma, derived from the same DHIES shared secret
    // under a separate domain (initialState = 1), so it is independent of
    // alpha, beta and msg_blind.
    component pExGamma = PoseidonEx(2, 3);
    pExGamma.initialState <== 1;
    pExGamma.inputs[0] <== ek_rho.outX;
    pExGamma.inputs[1] <== ek_rho.outY;
    var gamma = pExGamma.out[0];

    // Masked nonce coefficient: b = H_non(X, R_1..R_nu, m) + gamma mod q.
    // Revealing an unmasked b lets signers link sessions once m is public.
    component addModqB = add_mod_q(64, 4);
    addModqB.a <== hashB.out;
    addModqB.b <== gamma;
    b === addModqB.c;

    // ========================================================================
    // STEP 6: Compute blinded nonce R' = R + alpha*G + beta*X
    // ========================================================================
    log("Step 6: Computing blinded nonce R'");
    
    // Compute alpha * G
    component alpha_G = Secp256k1Mul();
    alpha_G.scalar <== alpha;
    alpha_G.xP <== G[0];
    alpha_G.yP <== G[1];
    
    // Compute beta * X
    component beta_X = Secp256k1Mul();
    beta_X.scalar <== beta;
    beta_X.xP <== X[0];
    beta_X.yP <== X[1];

    // R'' = alpha*G + beta*X
    component add1 = Secp256k1AddComplete();
    add1.xP <== alpha_G.outX;
    add1.yP <== alpha_G.outY;
    add1.xQ <== beta_X.outX;
    add1.yQ <== beta_X.outY;
    
    // R' = R + R'' = R + alpha*G + beta*X
    component add2 = Secp256k1AddComplete();
    add2.xP <== add1.outX;
    add2.yP <== add1.outY;
    add2.xQ <== R_eff.outX;  // Use computed R, not public input
    add2.yQ <== R_eff.outY;
    
    log("R'.x:", add2.outX);
    log("R'.y:", add2.outY);

    // ========================================================================
    // STEP 7: Verify challenge c = H(R', X, m) + beta mod q
    // ========================================================================
    log("Step 7: Final Schnorr challenge verification");
    
    // Compute c' = SHA256(R'.x || X.x || m)
    component hash = Sha256(bitLength * 3);
    
    // Write R'.x coordinate
    component Rbits = Num2Bits(bitLength);    
    add2.outX ==> Rbits.in;
    for (var i = 0; i < bitLength; i++) {
        Rbits.out[i] ==> hash.in[i];
    }
    
    // Write X.x coordinate
    component Xbits = Num2Bits(bitLength);    
    X[0] ==> Xbits.in;
    for (var i = 0; i < bitLength; i++) {
        Xbits.out[i] ==> hash.in[bitLength + i];
    }

    // Write message m
    component msgbits = Num2Bits(bitLength);    
    msg ==> msgbits.in;
    for (var i = 0; i < bitLength; i++) {
        msgbits.out[i] ==> hash.in[(bitLength * 2) + i];
    } 

    component shaOutputAsNumber = Bits2Num(bitLength);   
    for (var i = 0; i < bitLength; i++) {
        hash.out[i] ==> shaOutputAsNumber.in[i];
    } 

    // Verify c = H(R', X, m) + beta mod q
    component addModq = add_mod_q(64, 4); 
    addModq.a <== shaOutputAsNumber.out;
    addModq.b <== beta;
    
    log("Computed c:", addModq.c);
    log("Provided c:", c);
    c === addModq.c;
    
    log("=== BMuSig2 NIZK verification complete! ===");
}

// ============================================================================
// HELPER TEMPLATES (from circ_secq256k1.circom)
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

    // Range-check every limb; otherwise non-canonical limbs can change the
    // result of the big-integer arithmetic that consumes them.
    component limbBits[chunks];
    for (var i = 0; i < chunks; i++) {
        limbBits[i] = Num2Bits(bits);
        limbBits[i].in <== out[i];
    }
}

// Computes (a + b) mod q where q is the secp256k1 scalar field order
// Requires arithmetization field > q (use secq256k1)
template add_mod_q(n, k) {
    signal input a;
    signal input b;
    signal output c;
    
    component splittA = SplitIntoChunks(n, k);
    splittA.in <== a;
    
    component splittB = SplitIntoChunks(n, k);
    splittB.in <== b;
    
    component qChunks = SplitIntoChunks(n, k);
    // secp256k1 scalar field order q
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

// Calculates (a + b) mod p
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
        out[idx] <== big_add.out[idx] + lt.out * (big_sub.out[idx] - big_add.out[idx]);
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
// Public inputs: X[2], R1[2], R2[2], b, c, C0[2], Cmsg, ek[2]
// Count: 2+2+2+1+1+2+1+2 = 13 elements
// Private inputs: rho, witness[1]
component main {public [X, R1, R2, b, c, C0, Cmsg, ek]} = BMuSig2(1);
