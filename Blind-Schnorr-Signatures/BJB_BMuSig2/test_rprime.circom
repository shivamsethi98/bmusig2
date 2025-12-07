pragma circom 2.0.0;
include "../circomlib/circuits/bitify.circom";
include "../circomlib/circuits/escalarmulfix.circom";
include "../circomlib/circuits/escalarmulany.circom";
include "../circomlib/circuits/babyjub.circom";

template TestRprime() {
    var bits = 254;
    var base[2] = [
        5299619240641551281634865583518297030282874472190772894086521144482721001553,
        16950150798460657717958625567821834550301663161624707787222815936182638968203
    ];
    
    // Inputs: alpha, beta, X, R
    signal input alpha;
    signal input beta;
    signal input X[2];
    signal input R[2];
    
    // Outputs: R' = R + alpha*G + beta*X
    signal output Rprime[2];
    signal output alphaG[2];
    signal output betaX[2];
    signal output sum1[2];  // alphaG + betaX
    
    // Compute alpha*G
    component n2b_alpha = Num2Bits(bits);
    n2b_alpha.in <== alpha;
    
    component mul_alphaG = EscalarMulFix(bits, base);
    for (var i = 0; i < bits; i++) {
        mul_alphaG.e[i] <== n2b_alpha.out[i];
    }
    alphaG[0] <== mul_alphaG.out[0];
    alphaG[1] <== mul_alphaG.out[1];
    
    // Compute beta*X
    component n2b_beta = Num2Bits(bits);
    n2b_beta.in <== beta;
    
    component mul_betaX = EscalarMulAny(bits);
    mul_betaX.p[0] <== X[0];
    mul_betaX.p[1] <== X[1];
    for (var i = 0; i < bits; i++) {
        mul_betaX.e[i] <== n2b_beta.out[i];
    }
    betaX[0] <== mul_betaX.out[0];
    betaX[1] <== mul_betaX.out[1];
    
    // add1 = alphaG + betaX
    component add1 = BabyAdd();
    add1.x1 <== mul_alphaG.out[0];
    add1.y1 <== mul_alphaG.out[1];
    add1.x2 <== mul_betaX.out[0];
    add1.y2 <== mul_betaX.out[1];
    sum1[0] <== add1.xout;
    sum1[1] <== add1.yout;
    
    // add2 = add1 + R
    component add2 = BabyAdd();
    add2.x1 <== add1.xout;
    add2.y1 <== add1.yout;
    add2.x2 <== R[0];
    add2.y2 <== R[1];
    
    Rprime[0] <== add2.xout;
    Rprime[1] <== add2.yout;
}

component main = TestRprime();
