pub mod bn254_consts;
pub mod poseidon_bn254;
pub mod nizk;
pub mod poseidon;
pub mod protocol;

// Re-export main types for convenience
pub use nizk::{
    init_circuit, init_circuit_with_nonce_count, is_initialized, is_initialized_for,
    prove, verify, verify_with_nonce_count,
    BJBProof, BJBPublicInputs, BJBWitness, BJBPoint,
};
pub use poseidon::{PoseidonHasher, PoseidonEx, poseidon_sponge_7, poseidon_sponge_n};
pub use protocol::{
    generator, scalar_mul, point_add, to_affine,
    aggregate_public_keys, aggregate_public_keys_musig2, aggregate_nonces, aggregate_signatures,
    compute_key_agg_coeff, compute_all_key_agg_coeffs,
    verify_signature, verify_partial_signature, verify_aggregate_response,
    derive_blinding, combine_nonces, check_relation_native,
    setup_encryption_key, is_valid_point, DEFAULT_NONCE_COUNT,
    BJBMuSig2Signer, BJBMuSig2User, BJBUserRound2,
};
