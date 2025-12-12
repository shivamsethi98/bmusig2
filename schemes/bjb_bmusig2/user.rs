//! BJB MuSig2 User Implementation
//!
//! This module implements the user side of the BMuSig2 protocol
//! (the party requesting blind signatures).
//!
//! # Field Types
//! - `BN254Fr`: Hash outputs (b, c), point coordinates, circuit inputs
//! - `BJBFr`: Curve scalars for signatures, aggregation

use ark_ed_on_bn254::{EdwardsAffine, EdwardsProjective};
use rand::Rng;
use std::path::Path;

use crate::protocol::{
    BJBFr, BN254Fr, bn254_to_bjb,
    BJBMuSig2User as UserCore,
    aggregate_signatures, verify_signature,
    scalar_mul, point_add, to_affine,
};
use crate::nizk::{self, BJBProof, BJBPublicInputs};
use crate::poseidon::PoseidonHasher;

/// User state for BMuSig2 protocol
pub struct User {
    core: UserCore,
    /// Message being signed (in BN254 field for circuit)
    message: Option<BN254Fr>,
    /// Witness data for the NIZK proof (8 BN254 field elements)
    witness_data: Option<Vec<BN254Fr>>,
    /// Cached values from signing session
    c0: Option<EdwardsAffine>,
    cmsg: Option<BN254Fr>,
    /// Nonce coefficient in BN254 field (hash output)
    b: Option<BN254Fr>,
    /// Blinded challenge in BN254 field (hash output)
    c: Option<BN254Fr>,
    /// k_hint for circuit's verify_c_mod_q
    k_hint: Option<BN254Fr>,
}

impl User {
    /// Create new user with random encryption key
    pub fn new<R: Rng>(rng: &mut R) -> Self {
        Self {
            core: UserCore::new(rng),
            message: None,
            witness_data: None,
            c0: None,
            cmsg: None,
            b: None,
            c: None,
            k_hint: None,
        }
    }

    /// Get encryption public key
    pub fn encryption_key(&self) -> EdwardsAffine {
        self.core.encryption_key()
    }

    /// Prepare message and witness for signing
    /// witness_data should be 8 BN254 field elements that hash to the message
    pub fn prepare_message(&mut self, witness_data: Vec<BN254Fr>) {
        assert_eq!(witness_data.len(), 8, "Witness must have 8 elements");
        
        // Hash witness to get message (matches circuit)
        let hasher = PoseidonHasher::new();
        let msg = hasher.hash(&witness_data);
        
        self.message = Some(msg);
        self.witness_data = Some(witness_data);
    }

    /// Process aggregated nonces and return blinded challenge
    /// This is called after receiving R1_agg and R2_agg from signers
    /// Returns (b, c) in BN254 field for circuit and signer operations
    pub fn process_nonces<R: Rng>(
        &mut self,
        rng: &mut R,
        x_agg: &EdwardsAffine,
        r1_agg: &EdwardsAffine,
        r2_agg: &EdwardsAffine,
    ) -> (BN254Fr, BN254Fr) {
        let msg = self.message.expect("Must prepare message first");
        
        // Encrypt the message
        let (c0, cmsg) = self.core.encrypt_message(rng, &msg);
        self.c0 = Some(c0);
        self.cmsg = Some(cmsg);
        
        // Compute nonce coefficient b = H_non(X, R1, R2, msg)
        // b is in BN254 field
        let b = UserCore::compute_nonce_coeff(x_agg, r1_agg, r2_agg, &msg);
        self.b = Some(b);
        
        // Compute effective R = R1 + b*R2
        // Need to convert b to BJB scalar for scalar mul
        let b_bjb = bn254_to_bjb(&b);
        
        let r1_proj = EdwardsProjective::from(*r1_agg);
        let r2_proj = EdwardsProjective::from(*r2_agg);
        let b_r2 = scalar_mul(&b_bjb, &r2_proj);
        let r_eff = point_add(&r1_proj, &b_r2);
        let r_eff_affine = to_affine(&r_eff);
        
        // Compute blinded challenge with k_hint (returns BN254Fr)
        let (c, k_hint) = self.core.compute_blinded_challenge_with_hint(x_agg, &r_eff_affine, &msg);
        self.c = Some(c);
        self.k_hint = Some(k_hint);
        
        (b, c)
    }

    /// Get b and c values (already in BN254 field)
    pub fn get_challenge(&self) -> (BN254Fr, BN254Fr) {
        let b = self.b.expect("Must process nonces first");
        let c = self.c.expect("Must process nonces first");
        (b, c)
    }

    /// Generate NIZK proof that the blinding was done correctly
    /// Returns (proof, circuit_public_inputs, structured_public_inputs)
    pub fn generate_proof(
        &self,
        base_path: &Path,
        x_agg: &EdwardsAffine,
        r1_agg: &EdwardsAffine,
        r2_agg: &EdwardsAffine,
        r_agg: &EdwardsAffine,
    ) -> Result<(BJBProof, Vec<ark_bn254::Fr>, BJBPublicInputs), nizk::NizkError> {
        let (public_inputs, witness) = self.core.prepare_proof_inputs(
            x_agg,
            r1_agg,
            r2_agg,
            r_agg,
            &self.b.expect("Must process nonces first"),
            &self.c.expect("Must process nonces first"),
            &self.cmsg.expect("Must process nonces first"),
            &self.c0.expect("Must process nonces first"),
            self.witness_data.as_ref().expect("Must prepare message first"),
            &self.k_hint.expect("Must process nonces first"),
        );
        
        let (proof, circuit_inputs, _metrics) = nizk::prove(base_path, &public_inputs, &witness)?;
        Ok((proof, circuit_inputs, public_inputs))
    }

    /// Process partial signatures and produce final unblinded signature
    pub fn finalize_signature(&self, partial_sigs: &[BJBFr]) -> BJBFr {
        // Aggregate partial signatures
        let s_blinded = aggregate_signatures(partial_sigs);
        
        // Unblind
        self.core.unblind_signature(&s_blinded)
    }

    /// Verify the final signature
    pub fn verify_final_signature(
        x: &EdwardsAffine,
        r: &EdwardsAffine,
        s: &BJBFr,
        msg: &BN254Fr,
    ) -> bool {
        verify_signature(x, r, s, msg)
    }

    /// Clear session state
    pub fn clear_session(&mut self) {
        self.message = None;
        self.witness_data = None;
        self.c0 = None;
        self.cmsg = None;
        self.b = None;
        self.c = None;
        self.k_hint = None;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use ark_std::test_rng;

    #[test]
    fn test_user_creation() {
        let mut rng = test_rng();
        let user = User::new(&mut rng);
        let ek = user.encryption_key();
        println!("User EK: ({:?}, {:?})", ek.x, ek.y);
    }

    #[test]
    fn test_message_preparation() {
        let mut rng = test_rng();
        let mut user = User::new(&mut rng);
        
        // Create 8 witness elements
        let witness: Vec<BN254Fr> = (0..8).map(|i| BN254Fr::from(i as u64)).collect();
        user.prepare_message(witness);
        
        assert!(user.message.is_some());
    }
}
