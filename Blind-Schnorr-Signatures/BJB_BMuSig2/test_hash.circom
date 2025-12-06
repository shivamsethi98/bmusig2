pragma circom 2.1.6;
include "../circomlib/circuits/poseidon.circom";

template TestPoseidon8() {
    signal input witness[8];
    signal output msg;
    
    component hashWitness = Poseidon(8);
    for (var i = 0; i < 8; i++) {
        hashWitness.inputs[i] <== witness[i];
    }
    msg <== hashWitness.out;
}

component main = TestPoseidon8();
