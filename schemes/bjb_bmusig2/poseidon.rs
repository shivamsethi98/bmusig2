
use ark_bn254::Fr;
use light_poseidon::{Poseidon, PoseidonHasher as LightPoseidonHasher};

use crate::poseidon_bn254;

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

    /// Hash 3 elements (circomlib-compatible) - uses native Poseidon(3), NOT sponge
    pub fn hash3(&self, a: &Fr, b: &Fr, c: &Fr) -> Fr {
        let mut poseidon = Poseidon::<Fr>::new_circom(3).expect("Failed to create Poseidon(3)");
        poseidon.hash(&[*a, *b, *c]).expect("Hash failed")
    }

    /// Hash variable number of elements (uses sponge construction for >12 inputs)
    pub fn hash(&self, inputs: &[Fr]) -> Fr {
        if inputs.is_empty() {
            return Fr::from(0u64);
        }
        // light-poseidon supports 1-12 inputs natively
        if inputs.len() <= 12 {
            let mut poseidon = Poseidon::<Fr>::new_circom(inputs.len()).expect("Failed to create Poseidon");
            return poseidon.hash(inputs).expect("Hash failed");
        }
        
        // Sponge construction for >12 inputs
        let mut acc = {
            let mut poseidon = Poseidon::<Fr>::new_circom(2).expect("Failed to create Poseidon(2)");
            poseidon.hash(&[inputs[0], inputs[1]]).expect("Hash failed")
        };
        for inp in inputs.iter().skip(2) {
            let mut poseidon = Poseidon::<Fr>::new_circom(2).expect("Failed to create Poseidon(2)");
            acc = poseidon.hash(&[acc, *inp]).expect("Hash failed");
        }
        acc
    }
}

impl Default for PoseidonHasher {
    fn default() -> Self {
        Self::new()
    }
}

/// PoseidonEx - for multi-output squeezing (like circom's PoseidonEx)
/// Returns full sponge state after permutation
pub struct PoseidonEx;

impl PoseidonEx {
    pub fn new() -> Self {
        Self
    }

    /// Hash 2 inputs and return full 3-element state
    /// This matches circomlib's PoseidonEx(2, 3) construction
    /// Returns [state[0], state[1], state[2]] after the permutation
    pub fn hash_2_3(&self, input0: &Fr, input1: &Fr) -> [Fr; 3] {
        poseidon_bn254::hash_full_state(&[*input0, *input1])
    }

    /// Same as `hash_2_3` with circomlib's `initialState` set (domain separation)
    pub fn hash_2_3_with_initial_state(&self, input0: &Fr, input1: &Fr, initial_state: &Fr) -> [Fr; 3] {
        poseidon_bn254::hash_full_state_with_initial_state(&[*input0, *input1], *initial_state)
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

/// Generalized Poseidon sponge for N elements (N >= 2)
/// Chains Poseidon(2) calls: h1 = P(in[0], in[1]), h2 = P(h1, in[2]), ...
/// Used for 4-nonce variant (11 inputs) matching circuit's PoseidonSponge11
pub fn poseidon_sponge_n(inputs: &[Fr]) -> Fr {
    assert!(inputs.len() >= 2);
    let hasher = PoseidonHasher::new();
    let mut acc = hasher.hash2(&inputs[0], &inputs[1]);
    for inp in &inputs[2..] {
        acc = hasher.hash2(&acc, inp);
    }
    acc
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
    fn test_poseidon_ex_returns_full_state() {
        let poseidon_ex = PoseidonEx::new();
        let state = poseidon_ex.hash_2_3(&Fr::from(1u64), &Fr::from(2u64));
        
        // Verify we get 3 elements
        println!("PoseidonEx state[0] = {:?}", state[0]);
        println!("PoseidonEx state[1] = {:?}", state[1]);
        println!("PoseidonEx state[2] = {:?}", state[2]);
        
        // All elements should be non-zero for non-trivial inputs
        use ark_ff::Zero;
        assert!(!state[0].is_zero());
        assert!(!state[1].is_zero());
        assert!(!state[2].is_zero());
    }

    #[test]
    fn test_hash3_matches_circomlib() {
        // circomlib Poseidon([1, 2, 3]) = 6542985608222806190361240322586112750744169038454362455181422643027100751666
        use std::str::FromStr;
        let expected = Fr::from_str("6542985608222806190361240322586112750744169038454362455181422643027100751666").unwrap();
        
        let hasher = PoseidonHasher::new();
        let result = hasher.hash3(&Fr::from(1u64), &Fr::from(2u64), &Fr::from(3u64));
        
        println!("Expected: {:?}", expected);
        println!("Got:      {:?}", result);
        
        assert_eq!(result, expected, "hash3 must match circomlib Poseidon([1,2,3])");
    }
}
