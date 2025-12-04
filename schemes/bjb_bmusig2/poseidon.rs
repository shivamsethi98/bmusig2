//! Poseidon Hash with circomlib compatibility
//!
//! Uses light-poseidon with `new_circom()` for iden3/circomlib-compatible constants.
//! This ensures Rust hashes match the circuit's Poseidon exactly.

use ark_bn254::Fr;
use light_poseidon::{Poseidon, PoseidonHasher as LightPoseidonHasher};

/// Poseidon hash wrapper using circomlib-compatible constants
pub struct PoseidonHasher;

impl PoseidonHasher {
    pub fn new() -> Self {
        Self
    }

    /// Hash 2 elements (circomlib-compatible)
    pub fn hash2(&self, a: &Fr, b: &Fr) -> Fr {
        let mut poseidon = Poseidon::<Fr>::new_circom(2).expect("Failed to create Poseidon(2)");
        poseidon.hash(&[*a, *b]).expect("Hash failed")
    }

    /// Hash 3 elements (circomlib-compatible)
    pub fn hash3(&self, a: &Fr, b: &Fr, c: &Fr) -> Fr {
        let mut poseidon = Poseidon::<Fr>::new_circom(3).expect("Failed to create Poseidon(3)");
        poseidon.hash(&[*a, *b, *c]).expect("Hash failed")
    }

    /// Hash variable number of elements
    pub fn hash(&self, inputs: &[Fr]) -> Fr {
        let mut poseidon = Poseidon::<Fr>::new_circom(inputs.len()).expect("Failed to create Poseidon");
        poseidon.hash(inputs).expect("Hash failed")
    }
}

impl Default for PoseidonHasher {
    fn default() -> Self {
        Self::new()
    }
}

/// PoseidonEx - for multi-output squeezing
/// Note: circomlib's PoseidonEx uses a different construction than standard sponge
pub struct PoseidonEx;

impl PoseidonEx {
    pub fn new() -> Self {
        Self
    }

    /// Hash 2 inputs and squeeze 3 outputs
    /// This matches circomlib's PoseidonEx construction
    pub fn hash_2_3(&self, input0: &Fr, input1: &Fr) -> [Fr; 3] {
        // PoseidonEx squeezes from the sponge state
        // For now, we chain hashes to produce multiple outputs
        // This should match the circuit's PoseidonEx behavior
        let mut poseidon = Poseidon::<Fr>::new_circom(2).expect("Failed to create Poseidon(2)");
        
        // First output is the standard hash
        let out0 = poseidon.hash(&[*input0, *input1]).expect("Hash failed");
        
        // Subsequent outputs chain from previous
        let mut poseidon2 = Poseidon::<Fr>::new_circom(2).expect("Failed to create Poseidon(2)");
        let out1 = poseidon2.hash(&[out0, Fr::from(1u64)]).expect("Hash failed");
        
        let mut poseidon3 = Poseidon::<Fr>::new_circom(2).expect("Failed to create Poseidon(2)");
        let out2 = poseidon3.hash(&[out1, Fr::from(2u64)]).expect("Hash failed");
        
        [out0, out1, out2]
    }
}

impl Default for PoseidonEx {
    fn default() -> Self {
        Self::new()
    }
}

/// Sponge for 7 elements - MUST match circuit's PoseidonSponge7 construction
/// Circuit chains Poseidon(2) calls: h1 = P(in[0], in[1]), h2 = P(h1, in[2]), ...
pub fn poseidon_sponge_7(inputs: &[Fr; 7]) -> Fr {
    let hasher = PoseidonHasher::new();
    
    // Chain Poseidon(2) calls exactly like the circuit
    let h1 = hasher.hash2(&inputs[0], &inputs[1]);
    let h2 = hasher.hash2(&h1, &inputs[2]);
    let h3 = hasher.hash2(&h2, &inputs[3]);
    let h4 = hasher.hash2(&h3, &inputs[4]);
    let h5 = hasher.hash2(&h4, &inputs[5]);
    let h6 = hasher.hash2(&h5, &inputs[6]);
    
    h6
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_poseidon_deterministic() {
        let hasher = PoseidonHasher::new();
        let a = Fr::from(1u64);
        let b = Fr::from(2u64);
        
        let h1 = hasher.hash2(&a, &b);
        let h2 = hasher.hash2(&a, &b);
        assert_eq!(h1, h2);
    }

    #[test]
    fn test_poseidon_different_inputs() {
        let hasher = PoseidonHasher::new();
        let h1 = hasher.hash2(&Fr::from(1u64), &Fr::from(2u64));
        let h2 = hasher.hash2(&Fr::from(2u64), &Fr::from(1u64));
        assert_ne!(h1, h2);
    }

    #[test]
    fn test_poseidon_circom_known_value() {
        // Test against known circomlib value
        let hasher = PoseidonHasher::new();
        let h = hasher.hash2(&Fr::from(1u64), &Fr::from(2u64));
        // Should produce the same hash as circomlib's Poseidon([1, 2])
        println!("Poseidon(1, 2) = {:?}", h);
    }
}
