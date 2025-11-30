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
pub use protocol::{BMuSig2Signer, BMuSig2User};
pub use nizk::{
    init_circuit, is_initialized, prove, verify,
    BMuSig2Proof, BMuSig2PublicInputs, BMuSig2Witness,
    ark_point_to_bytes, ark_fr_to_bytes,
};