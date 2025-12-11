// BJB Schnorr Signature Verification Circuit
// Verifies: s * G == R + c * X  where c = Poseidon(R.x, X.x, msg)
//
// This circuit is used to verify BJB_BMuSig2 final signatures on-chain
// via a Groth16 proof verified using BN254 precompiles.
//
// Public inputs: X (aggregated pubkey), msg
// Private inputs: R (nonce), s (scalar)
//
// The verifier only needs to know the public key and message.
// The actual signature (R, s) is hidden in the proof.

pragma circom 2.1.6;

include "../circomlib/circuits/babyjub.circom";
include "../circomlib/circuits/escalarmulany.circom";
include "../circomlib/circuits/escalarmulfix.circom";
include "../circomlib/circuits/bitify.circom";
include "../circomlib/circuits/poseidon.circom";
include "../circomlib/circuits/comparators.circom";
include "../circomlib/circuits/gates.circom";

// ============================================================================
// BJB Schnorr Signature Verifier
// ============================================================================
// 
// Schnorr equation: s * G = R + c * X
// where c = Poseidon(R.x, X.x, msg)
//
// This matches the verification in bjb_bmusig2/protocol.rs:verify_signature()
//
// Note: We use circomlib coordinates (not arkworks) for Poseidon compatibility.
// The BASE8 generator is the standard circomlib Baby Jubjub generator.
//
template BJBSchnorrVerify() {
    // PUBLIC INPUTS
    signal input Ax;            // X-coordinate of aggregated public key (circomlib form)
    signal input Ay;            // Y-coordinate of aggregated public key
    signal input M;             // Message hash (Poseidon hash of witness data)
    
    // PRIVATE INPUTS (hidden in proof)
    signal input Rx;            // X-coordinate of signature nonce R
    signal input Ry;            // Y-coordinate of signature nonce R
    signal input s;             // Signature scalar
    
    var i;
    
    // Baby Jubjub subgroup order
    var SUBGROUP_ORDER = 2736030358979909402780800718157159386076813972158567259200215660948447373041;
    
    // BASE8 generator (circomlib standard)
    var BASE8[2] = [
        5299619240641551281634865583518297030282874472190772894086521144482721001553,
        16950150798460657717958625567821834550301663161624707787222815936182638968203
    ];

    // ========================================================================
    // STEP 1: Verify s < subgroup order (range check)
    // ========================================================================
    component snum2bits = Num2Bits(253);
    snum2bits.in <== s;
    
    component compConstant = CompConstant(SUBGROUP_ORDER - 1);
    for (i = 0; i < 253; i++) {
        compConstant.in[i] <== snum2bits.out[i];
    }
    compConstant.in[253] <== 0;
    compConstant.out === 0;  // s must be < subgroup order
    
    // ========================================================================
    // STEP 2: Compute challenge c = Poseidon(R.x, X.x, M)
    // ========================================================================
    // This matches the hash in verify_signature():
    //   c = hasher.hash3(&r.x, &x.x, msg)
    component hashC = Poseidon(3);
    hashC.inputs[0] <== Rx;
    hashC.inputs[1] <== Ax;
    hashC.inputs[2] <== M;
    
    signal c;
    c <== hashC.out;
    
    // Convert c to bits for scalar multiplication
    component c2bits = Num2Bits_strict();
    c2bits.in <== c;
    
    // ========================================================================
    // STEP 3: Compute LHS = s * G (using fixed-base scalar multiplication)
    // ========================================================================
    component mulSG = EscalarMulFix(253, BASE8);
    for (i = 0; i < 253; i++) {
        mulSG.e[i] <== snum2bits.out[i];
    }
    // LHS = (mulSG.out[0], mulSG.out[1])
    
    // ========================================================================
    // STEP 4: Compute c * X (any-base scalar multiplication)
    // ========================================================================
    // First, ensure X is not the point at infinity
    component isXZero = IsZero();
    isXZero.in <== Ax;
    isXZero.out === 0;  // X.x must not be zero
    
    component mulCX = EscalarMulAny(254);
    for (i = 0; i < 254; i++) {
        mulCX.e[i] <== c2bits.out[i];
    }
    mulCX.p[0] <== Ax;
    mulCX.p[1] <== Ay;
    // c*X = (mulCX.out[0], mulCX.out[1])
    
    // ========================================================================
    // STEP 5: Compute RHS = R + c * X
    // ========================================================================
    component addRCX = BabyAdd();
    addRCX.x1 <== Rx;
    addRCX.y1 <== Ry;
    addRCX.x2 <== mulCX.out[0];
    addRCX.y2 <== mulCX.out[1];
    // RHS = (addRCX.xout, addRCX.yout)
    
    // ========================================================================
    // STEP 6: Verify LHS == RHS (s * G == R + c * X)
    // ========================================================================
    mulSG.out[0] === addRCX.xout;
    mulSG.out[1] === addRCX.yout;
}

// Main component with public inputs
// Public: Ax, Ay, M (the verifier knows the public key and message)
// Private: Rx, Ry, s (the signature is hidden)
component main {public [Ax, Ay, M]} = BJBSchnorrVerify();
