//! Poseidon hash for BN254 - ported from spartan-ecdsa
//! Uses ark_ff instead of ff crate

use ark_bn254::Fr;
use ark_ff::{Field, Zero};

use crate::bn254_consts::*;

pub struct PoseidonConstants {
    pub round_keys: Vec<Fr>,
    pub mds_matrix: Vec<Vec<Fr>>,
    pub num_full_rounds: usize,
    pub num_partial_rounds: usize,
}

impl PoseidonConstants {
    pub fn new(
        round_constants: Vec<Fr>,
        mds_matrix: Vec<Vec<Fr>>,
        num_full_rounds: usize,
        num_partial_rounds: usize,
    ) -> Self {
        Self {
            num_full_rounds,
            num_partial_rounds,
            mds_matrix,
            round_keys: round_constants,
        }
    }
}

pub struct Poseidon {
    pub state: [Fr; 3],
    pub constants: PoseidonConstants,
    pub pos: usize,
}

impl Poseidon {
    pub fn new(constants: PoseidonConstants) -> Self {
        let state = [Fr::zero(); 3];
        Self {
            state,
            constants,
            pos: 0,
        }
    }

    pub fn hash(&mut self, input: &[Fr; 2]) -> Fr {
        self.hash_with_initial_state(input, Fr::zero())
    }

    /// Like `hash`, with the capacity element set to `initial_state`
    /// (circomlib `PoseidonEx(2, 3).initialState`).
    pub fn hash_with_initial_state(&mut self, input: &[Fr; 2], initial_state: Fr) -> Fr {
        // add the domain tag (circom uses 0 as initial state)
        let domain_tag = initial_state;
        let input = [domain_tag, input[0], input[1]];

        self.state = input;
        self.pos = 0;

        let full_rounds_half = self.constants.num_full_rounds / 2;

        // First half of full rounds
        for _ in 0..full_rounds_half {
            self.full_round();
        }

        // Partial rounds
        for _ in 0..self.constants.num_partial_rounds {
            self.partial_round();
        }

        // Second half of full rounds
        for _ in 0..full_rounds_half {
            self.full_round();
        }

        self.state[0]
    }

    fn add_constants(&mut self) {
        // Add round constants
        for i in 0..self.state.len() {
            self.state[i] += self.constants.round_keys[i + self.pos];
        }
    }

    // MDS matrix multiplication
    fn matrix_mul(&mut self) {
        let mut result = [Fr::zero(); 3];

        for (i, val) in self.constants.mds_matrix.iter().enumerate() {
            let mut tmp = Fr::zero();
            for (j, element) in self.state.iter().enumerate() {
                tmp += val[j] * element;
            }
            result[i] = tmp;
        }

        self.state = result;
    }

    fn full_round(&mut self) {
        let t = self.state.len();
        self.add_constants();

        // S-boxes (x^5)
        for i in 0..t {
            let x2 = self.state[i].square();
            let x4 = x2.square();
            self.state[i] = x4 * self.state[i];
        }

        self.matrix_mul();

        // Update the position of the round constants that are added
        self.pos += self.state.len();
    }

    fn partial_round(&mut self) {
        self.add_constants();

        // S-box only on first element (x^5)
        let x2 = self.state[0].square();
        let x4 = x2.square();
        self.state[0] = x4 * self.state[0];

        self.matrix_mul();

        // Update the position of the round constants that are added
        self.pos += self.state.len();
    }
}

/// Hash 2 inputs returning single output (standard Poseidon)
pub fn hash(input: &[Fr; 2]) -> Fr {
    let constants = PoseidonConstants::new(
        ROUND_CONSTANTS.to_vec(),
        vec![
            MDS_MATRIX[0].to_vec(),
            MDS_MATRIX[1].to_vec(),
            MDS_MATRIX[2].to_vec(),
        ],
        NUM_FULL_ROUNDS,
        NUM_PARTIAL_ROUNDS,
    );
    let mut poseidon = Poseidon::new(constants);
    poseidon.hash(input)
}


pub fn hash_full_state(input: &[Fr; 2]) -> [Fr; 3] {
    hash_full_state_with_initial_state(input, Fr::zero())
}

/// Full-state hash with a given capacity element (circomlib `PoseidonEx`
/// `initialState`). Used for domain-separated key derivation.
pub fn hash_full_state_with_initial_state(input: &[Fr; 2], initial_state: Fr) -> [Fr; 3] {
    let constants = PoseidonConstants::new(
        ROUND_CONSTANTS.to_vec(),
        vec![
            MDS_MATRIX[0].to_vec(),
            MDS_MATRIX[1].to_vec(),
            MDS_MATRIX[2].to_vec(),
        ],
        NUM_FULL_ROUNDS,
        NUM_PARTIAL_ROUNDS,
    );
    let mut poseidon = Poseidon::new(constants);
    let _ = poseidon.hash_with_initial_state(input, initial_state);
    poseidon.state
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_poseidon_deterministic() {
        let a = Fr::from(1u64);
        let b = Fr::from(2u64);

        let h1 = hash(&[a, b]);
        let h2 = hash(&[a, b]);
        assert_eq!(h1, h2);
    }

    #[test]
    fn test_poseidon_different_inputs() {
        let h1 = hash(&[Fr::from(1u64), Fr::from(2u64)]);
        let h2 = hash(&[Fr::from(2u64), Fr::from(1u64)]);
        assert_ne!(h1, h2);
    }

    #[test]
    fn test_full_state_returns_three_elements() {
        let state = hash_full_state(&[Fr::from(1u64), Fr::from(2u64)]);
        // Just verify we get 3 different non-zero elements
        assert_ne!(state[0], Fr::zero());
        assert_ne!(state[1], Fr::zero());
        assert_ne!(state[2], Fr::zero());
        println!("state[0] = {:?}", state[0]);
        println!("state[1] = {:?}", state[1]);
        println!("state[2] = {:?}", state[2]);
    }
}
