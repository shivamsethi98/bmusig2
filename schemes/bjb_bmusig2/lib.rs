pub mod bn254_consts;
pub mod poseidon_bn254;
pub mod nizk;
pub mod poseidon;
pub mod protocol;
pub mod signer;

// Re-export main types for convenience
pub use nizk::{
    init_circuit, is_initialized, prove, verify,
    BJBProof, BJBPublicInputs, BJBWitness, BJBPoint,
};
pub use poseidon::{PoseidonHasher, PoseidonEx, poseidon_sponge_7};
pub use protocol::{
    generator, scalar_mul, point_add, to_affine,
    aggregate_public_keys, aggregate_public_keys_musig2, aggregate_nonces, aggregate_signatures,
    compute_key_agg_coeff, compute_all_key_agg_coeffs,
    verify_signature, compute_k_hint,
    BJBMuSig2Signer, BJBMuSig2User,
};
pub use signer::Signer;
