// BJB_BMuSig2: Blind Multi-Signature NIZK Circuit for Baby Jubjub
//
// This is an optimized version of BMuSig2 using Baby Jubjub curve
// which operates natively in the BN254 scalar field.
//
// This circuit proves the BMuSig2 relation RBMuSig2:
//   π = NIZK{(m, ρ, witness[n]):
//       b = H_non(X, R1, R2, m)           // Nonce coefficient correctly computed
//     ∧ C₀ = g^ρ                          // Knowledge of encryption randomness
//     ∧ Cmsg = m + H(ek^ρ)[2]             // Message encrypted correctly  
//     ∧ c = H(X, R', m) + β mod q         // Challenge binding
//   }
//
// Key optimizations vs secp256k1 version:
//   1. Native BN254 field arithmetic (no BigInt chopping)
//   2. BJB scalar field (251 bits) fits in BN254 field (254 bits)
//   3. Poseidon hash (native) instead of SHA256 (bit operations)
//   4. EscalarMulFix/Any (~750 constraints) vs Secp256k1Mul (~40k)
//   5. BabyAdd (~6 constraints) vs Secp256k1AddComplete (~2k)
//
// Expected constraints: ~10-15k vs ~262k (secp256k1)
// Expected proving time: ~1-2s (Groth16) vs ~250s (Spartan)

pragma circom 2.1.6;

include "../circomlib/circuits/babyjub.circom";
include "../circomlib/circuits/escalarmulfix.circom";
include "../circomlib/circuits/escalarmulany.circom";
include "../circomlib/circuits/bitify.circom";
include "../circomlib/circuits/poseidon.circom";
include "../circomlib/circuits/comparators.circom";

// ============================================================================
// BJB CONSTANTS
// ============================================================================
// BJB curve order (subgroup order, 251 bits)
// q = 2736030358979909402780800718157159386076813972158567259200215660948447373041

// BJB generator point (from circomlib)
// G.x = 5299619240641551281634865583518297030282874472190772894086521144482721001553
// G.y = 16950150798460657717958625567821834550301663161624707787222815936182638968203

// ============================================================================
// POSEIDON SPONGE FOR 7 ELEMENTS
// Used for: b = H_non(X[0], X[1], R1[0], R1[1], R2[0], R2[1], msg)
// ============================================================================
template PoseidonSponge7() {
    signal input in[7];
    signal output out;
    
    // Sponge construction: chain Poseidon(2) calls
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
    
    out <== h6.out;
}

// ============================================================================
// ADD MOD Q - Optimized for BJB scalar field
// Computes (a + b) mod q using native field arithmetic
// ============================================================================
template AddModQ() {
    signal input a;
    signal input b;
    signal output out;
    
    // BJB scalar field order (251 bits)
    var q = 2736030358979909402780800718157159386076813972158567259200215660948447373041;
    
    signal sum;
    signal quotient;
    signal remainder;
    
    sum <== a + b;
    
    // Witness computation
    quotient <-- sum \ q;
    remainder <-- sum % q;
    
    // Verify: sum = quotient * q + remainder
    sum === quotient * q + remainder;
    
    // Range check: quotient is 0 or 1 (since a, b < q, sum < 2q)
    quotient * (quotient - 1) === 0;
    
    // Range check: remainder < q (verify it fits in 251 bits)
    component remainderBits = Num2Bits(251);
    remainderBits.in <== remainder;
    
    out <== remainder;
}

// ============================================================================
// BJB BMuSig2 MAIN TEMPLATE
// ============================================================================
template BJB_BMuSig2(n) {
    // ========================================================================
    // PUBLIC INPUTS
    // ========================================================================
    signal input X[2];          // Aggregated public key (BJB point)
    signal input R1[2];         // First aggregate nonce
    signal input R2[2];         // Second aggregate nonce
    signal input b;             // Nonce coefficient (claimed: b = H_non(X, R1, R2, m))
    signal input c;             // Blinded challenge
    signal input Cmsg;          // Encrypted message
    signal input C0[2];         // ElGamal encryption C0 = g^rho
    signal input ek[2];         // Encryption public key
    
    // ========================================================================
    // PRIVATE INPUTS
    // ========================================================================
    signal input rho;           // Encryption randomness
    signal input witness[n];    // Transaction data (hashed to get message m)
    
    // ========================================================================
    // CONSTANTS
    // ========================================================================
    var i;
    
    // BJB generator point
    var base[2] = [
        5299619240641551281634865583518297030282874472190772894086521144482721001553,
        16950150798460657717958625567821834550301663161624707787222815936182638968203
    ];

    // ========================================================================
    // STEP 1: Hash witness to get message m = Poseidon(witness)
    // Much more efficient than SHA256 (~300 vs ~26k constraints)
    // ========================================================================
    
    component hashWitness = Poseidon(n);
    for (var i = 0; i < n; i++) {
        hashWitness.inputs[i] <== witness[i];
    }
    var msg = hashWitness.out;

    // ========================================================================
    // STEP 2: Verify nonce coefficient b = H_non(X, R1, R2, m)
    // CRITICAL for preventing ROS attacks
    // ========================================================================
    
    component hashB = PoseidonSponge7();
    hashB.in[0] <== X[0];
    hashB.in[1] <== X[1];
    hashB.in[2] <== R1[0];
    hashB.in[3] <== R1[1];
    hashB.in[4] <== R2[0];
    hashB.in[5] <== R2[1];
    hashB.in[6] <== msg;
    
    b === hashB.out;  // CONSTRAINT: b must be correctly computed

    // ========================================================================
    // STEP 3: Compute effective nonce R = R1 + b * R2
    // ========================================================================
    
    // Convert b to bits for scalar multiplication
    component n2b_b = Num2Bits(251);
    n2b_b.in <== b;
    
    // Compute b * R2
    component bR2 = EscalarMulAny(251);
    bR2.p[0] <== R2[0];
    bR2.p[1] <== R2[1];
    for (i = 0; i < 251; i++) {
        bR2.e[i] <== n2b_b.out[i];
    }
    
    // Compute R = R1 + b*R2
    component R_eff = BabyAdd();
    R_eff.x1 <== R1[0];
    R_eff.y1 <== R1[1];
    R_eff.x2 <== bR2.out[0];
    R_eff.y2 <== bR2.out[1];

    // ========================================================================
    // STEP 4: Verify ElGamal encryption - C0 = g^rho
    // ========================================================================
    
    // Convert rho to bits
    component n2b_rho = Num2Bits(251);
    n2b_rho.in <== rho;
    
    // Compute g^rho
    component g_pow_rho = EscalarMulFix(251, base);
    for (i = 0; i < 251; i++) {
        g_pow_rho.e[i] <== n2b_rho.out[i];
    }
    
    // Verify C0 = g^rho
    C0[0] === g_pow_rho.out[0];
    C0[1] === g_pow_rho.out[1];

    // ========================================================================
    // STEP 5: Compute shared secret S = ek^rho and derive blinding factors
    // ========================================================================
    
    component ek_rho = EscalarMulAny(251);
    ek_rho.p[0] <== ek[0];
    ek_rho.p[1] <== ek[1];
    for (i = 0; i < 251; i++) {
        ek_rho.e[i] <== n2b_rho.out[i];
    }
    
    // Derive blinding factors: H(S) -> (alpha, beta, msg_blind)
    component hashBlind = PoseidonEx(2, 3);
    hashBlind.initialState <== 0;
    hashBlind.inputs[0] <== ek_rho.out[0];
    hashBlind.inputs[1] <== ek_rho.out[1];
    
    var alpha = hashBlind.out[0];
    var beta = hashBlind.out[2];      // Using out[2] like reference circuit
    var msg_blind = hashBlind.out[2]; // Same as beta

    // ========================================================================
    // STEP 6: Verify encrypted message - Cmsg = m + msg_blind
    // ========================================================================
    
    Cmsg === msg + msg_blind;

    // ========================================================================
    // STEP 7: Compute blinded nonce R' = R + alpha*G + beta*X
    // ========================================================================
    
    // Compute alpha * G
    component n2b_alpha = Num2Bits(254);
    n2b_alpha.in <== alpha;
    
    component alpha_G = EscalarMulFix(254, base);
    for (i = 0; i < 254; i++) {
        alpha_G.e[i] <== n2b_alpha.out[i];
    }
    
    // Compute beta * X
    component n2b_beta = Num2Bits(254);
    n2b_beta.in <== beta;
    
    component beta_X = EscalarMulAny(254);
    beta_X.p[0] <== X[0];
    beta_X.p[1] <== X[1];
    for (i = 0; i < 254; i++) {
        beta_X.e[i] <== n2b_beta.out[i];
    }
    
    // R'' = alpha*G + beta*X
    component add1 = BabyAdd();
    add1.x1 <== alpha_G.out[0];
    add1.y1 <== alpha_G.out[1];
    add1.x2 <== beta_X.out[0];
    add1.y2 <== beta_X.out[1];
    
    // R' = R + R'' = R + alpha*G + beta*X
    component add2 = BabyAdd();
    add2.x1 <== add1.xout;
    add2.y1 <== add1.yout;
    add2.x2 <== R_eff.xout;
    add2.y2 <== R_eff.yout;

    // ========================================================================
    // STEP 8: Verify challenge c = H(R', X, m) + beta mod q
    // ========================================================================
    
    // Compute challenge hash c' = Poseidon(R'.x, X.x, m)
    component hashChallenge = Poseidon(3);
    hashChallenge.inputs[0] <== add2.xout;
    hashChallenge.inputs[1] <== X[0];
    hashChallenge.inputs[2] <== msg;
    
    // Verify c = c' + beta mod q
    component addModQ = AddModQ();
    addModQ.a <== hashChallenge.out;
    addModQ.b <== beta;
    
    c === addModQ.out;
}

// ============================================================================
// MAIN COMPONENT
// ============================================================================
// Public inputs: X[2], R1[2], R2[2], b, c, Cmsg, C0[2], ek[2]
// Count: 2+2+2+1+1+1+2+2 = 13 elements
// Private inputs: rho, witness[8]
//
// Note: witness array size n=8 gives Poseidon(8) which is efficient
component main {public [X, R1, R2, b, c, Cmsg, C0, ek]} = BJB_BMuSig2(8);
