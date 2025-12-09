pragma circom 2.1.6;

include "../circomlib/circuits/poseidon.circom";

template TestPoseidonEx() {
    signal input a;
    signal input b;
    signal output out0;
    signal output out1;
    signal output out2;
    
    component pEx = PoseidonEx(2, 3);
    pEx.initialState <== 0;
    pEx.inputs[0] <== a;
    pEx.inputs[1] <== b;
    
    out0 <== pEx.out[0];
    out1 <== pEx.out[1];
    out2 <== pEx.out[2];
}

component main = TestPoseidonEx();
