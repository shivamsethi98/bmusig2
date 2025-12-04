use ark_bn254::Fr;
use ark_ff::PrimeField;
use light_poseidon::{Poseidon, PoseidonHasher};

fn main() {
    // Test with simple inputs that we can verify against circomlib
    let input1 = Fr::from(1u64);
    let input2 = Fr::from(2u64);
    
    let mut poseidon = Poseidon::<Fr>::new_circom(2).unwrap();
    let hash = poseidon.hash(&[input1, input2]).unwrap();
    
    println!("Poseidon(1, 2) = {}", hash);
    
    // Expected from circomlib: check if this matches what the circuit expects
    // This is the value from: https://github.com/iden3/circomlibjs/blob/main/test/poseidon.js
    // poseidon([1,2]) = 7853200120776062878684798364095072458815029376092732009249414926327459813530
    let expected: Fr = "7853200120776062878684798364095072458815029376092732009249414926327459813530".parse().unwrap();
    
    println!("Expected:        {}", expected);
    println!("Match: {}", hash == expected);
}
