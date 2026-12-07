// BMuSig2 Blind Multi-Signature Scheme
//
// This crate implements the BMuSig2 protocol with Spartan NIZK proofs.

pub mod nizk;
pub mod protocol;
pub mod witness;
pub mod helpers;

// Re-export main types
pub use protocol::{
    BMuSig2Signer, BMuSig2User, verify_schnorr_signature, compute_sha256_witness, compute_witness_data,
    compute_msg_hash, check_relation_native, DEFAULT_NONCE_COUNT, INIT_MSG_LEN,
};
pub use helpers::setup_encryption_key;
pub use nizk::{
    init_circuit, init_circuit_with_nonce_count, is_initialized, is_initialized_for, prove, verify,
    BMuSig2Proof, BMuSig2PublicInputs, BMuSig2Witness,
    ark_point_to_bytes, ark_fr_to_bytes,
};

pub mod ark_types {
    pub use ark_secp256k1::{Affine, Fr, Projective, Fq, Config};
    pub use ark_serialize::{CanonicalSerialize, CanonicalDeserialize};
    pub use ark_ec::{AffineRepr, CurveGroup, PrimeGroup};
    pub use ark_ff::{PrimeField, UniformRand, Field};
    pub use ark_std::Zero;
}
