//! BJB_BMuSig2: Baby Jubjub-based Blind Multi-Signature Scheme
//!
//! This crate implements BMuSig2 using Baby Jubjub curve with Groth16 proofs.
//! 
//! # Key advantages over secp256k1/Spartan version:
//! - ~17k constraints vs ~262k (15x reduction)
//! - ~1-2s proving time vs ~250s (100x+ faster)
//! - Native BN254 field arithmetic (Montgomery form)
//! - On-chain verification via Solidity verifier
//!
//! # Architecture:
//! - `protocol`: Core BJB curve operations (projective MSM, Poseidon)
//! - `signer`: Multi-signer implementation (Round 1: nonces, Round 2: partial sig)
//! - `user`: Blind signature requester (encryption, blinding, proof generation)
//! - `nizk`: Groth16 proof generation/verification using ark-circom
//! - `poseidon`: Circomlib-compatible Poseidon hash (ported from spartan-ecdsa)
//!
//! # Usage:
//! ```ignore
//! use bjb_bmusig2::{Signer, User, init_circuit};
//! 
//! // Initialize circuit (once)
//! init_circuit(base_path)?;
//!
//! // Create signers and user
//! let mut signers: Vec<Signer> = (0..3).map(|_| Signer::new(&mut rng)).collect();
//! let mut user = User::new(&mut rng);
//!
//! // Round 1: Signers generate nonces
//! let nonces: Vec<_> = signers.iter_mut().map(|s| s.round1(&mut rng)).collect();
//!
//! // Aggregate and process
//! let (b, c) = user.process_nonces(&mut rng, &x_agg, &r1_agg, &r2_agg);
//!
//! // Generate NIZK proof
//! let (proof, public_inputs) = user.generate_proof(base_path, &x_agg, &r1_agg, &r2_agg)?;
//!
//! // Round 2: Signers produce partial signatures (after verifying proof)
//! let partial_sigs: Vec<_> = signers.iter().map(|s| s.round2(&b, &c)).collect();
//!
//! // Finalize
//! let s = user.finalize_signature(&partial_sigs);
//! ```

pub mod bn254_consts;
pub mod poseidon_bn254;
pub mod nizk;
pub mod poseidon;
pub mod protocol;
pub mod signer;
pub mod user;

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
pub use user::User;
