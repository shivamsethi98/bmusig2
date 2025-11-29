// BMuSig2 Blind Multi-Signature Scheme
//
// This crate implements the BMuSig2 protocol with BN254-based Groth16 NIZK.

pub mod mock_zk;
pub mod nizk_bn254;

// BN254 NIZK exports
pub use nizk_bn254::{
    init_circuit_bn254, is_initialized_bn254, prove_bn254, verify_bn254,
    BMuSig2ProofBN254, BMuSig2PublicInputsBN254, BMuSig2WitnessBN254,
    to_limbs, point_to_limbs,
};