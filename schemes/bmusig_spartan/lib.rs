// BMuSig2 Blind Multi-Signature Scheme
//
// This crate implements the BMuSig2 protocol with Spartan NIZK proofs.

pub mod mock_zk;
pub mod nizk;
pub mod protocol;
pub mod signer;
pub mod user;
pub mod witness;

// Re-export main types
pub use protocol::{BMuSig2Signer, BMuSig2User, verify_schnorr_signature, compute_sha256_witness, compute_witness_data, compute_msg_hash};
pub use nizk::{
    init_circuit, is_initialized, prove, verify,
    BMuSig2Proof, BMuSig2PublicInputs, BMuSig2Witness,
    ark_point_to_bytes, ark_fr_to_bytes,
};

// Re-export ark types to avoid version conflicts
// (bmusig_spartan uses ark 0.4.x, eval may use different versions)
pub mod ark_types {
    pub use ark_secp256k1::{Affine, Fr, Projective, Fq, Config};
    pub use ark_serialize::{CanonicalSerialize, CanonicalDeserialize};
    pub use ark_ec::{AffineRepr, CurveGroup, Group};
    pub use ark_ff::{PrimeField, UniformRand, Field};
    pub use ark_std::Zero;
}