use crate::k256_consts::*;
use crate::{Poseidon, PoseidonConstants};
pub use secq256k1::field::field_secp::FieldElement;

#[allow(dead_code)]
pub fn hash(input: &[FieldElement; 2]) -> FieldElement {
    let constants = PoseidonConstants::<FieldElement>::new(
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

    let result = poseidon.hash(input);

    result
}

/// Hash returning full state (like circom's PoseidonEx)
/// Returns [state[0], state[1], state[2]] after hashing
#[allow(dead_code)]
pub fn hash_full_state(input: &[FieldElement; 2]) -> [FieldElement; 3] {
    let constants = PoseidonConstants::<FieldElement>::new(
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
    let _ = poseidon.hash(input);
    poseidon.state
}

/// Full-state hash with a non-zero capacity offset (circom `PoseidonEx` with
/// `initialState = initial_state`). Used for domain-separated key derivation.
#[allow(dead_code)]
pub fn hash_full_state_with_initial_state(
    input: &[FieldElement; 2],
    initial_state: FieldElement,
) -> [FieldElement; 3] {
    let constants = PoseidonConstants::<FieldElement>::new(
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
