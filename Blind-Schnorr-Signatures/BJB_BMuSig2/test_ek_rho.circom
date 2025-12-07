pragma circom 2.1.6;

include "../circomlib/circuits/babyjub.circom";
include "../circomlib/circuits/escalarmulany.circom";
include "../circomlib/circuits/bitify.circom";

template TestEkRho() {
    signal input ek[2];
    signal input rho;
    signal output S[2];
    
    // Convert rho to bits (251 bits for BJB scalar)
    component n2b_rho = Num2Bits(251);
    n2b_rho.in <== rho;
    
    // S = ek^rho
    component ek_rho = EscalarMulAny(251);
    ek_rho.p[0] <== ek[0];
    ek_rho.p[1] <== ek[1];
    for (var i = 0; i < 251; i++) {
        n2b_rho.out[i] ==> ek_rho.e[i];
    }
    
    S[0] <== ek_rho.out[0];
    S[1] <== ek_rho.out[1];
    
    log("S.x =", ek_rho.out[0]);
    log("S.y =", ek_rho.out[1]);
}

component main = TestEkRho();
